"""honeypots/stage_fetch.py — the submit side of the staged-payload fetcher.

A decoy that sees an attacker name a second-stage URL in a request body does **not** fetch it.
Fetching attacker infrastructure from a decoy would (a) give a compromised decoy an outbound
path to the internet, and (b) reveal the decoy's own address to the operator. Instead the decoy
drops a *job* — a small JSON file naming the URL and the headers to send — into a directory it
shares with one other container, ``stage-fetcher`` (``stage_fetcher.py``). That container is the
only process on the sensor that can reach the Tor SOCKS proxy (``hp-tor``); it validates the job,
fetches over Tor, and stores the bytes encrypted. The decoy never learns what came back.

This module is the whole decoy-facing surface, and it is deliberately tiny: it writes a file and
returns. It imports nothing that talks to a network, so linking it into a decoy adds no outbound
capability to that decoy. The isolation is structural — a decoy cannot fetch even if its own code
is turned against it, because it has no route and no proxy, only a drop directory.

The drop directory is ``<HONEYLENS_LOG_ROOT>/stage-jobs`` by default (a volume both containers
mount). One job per file; the fetcher renames the file into a ``claimed`` subdirectory before
acting on it, so a job is fetched at most once.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import time
from pathlib import Path
from urllib.parse import urlsplit

logger = logging.getLogger("honeylens.stage_fetch")

# Where jobs are dropped. A directory of the shared log volume, so no new mount is needed and the
# path exists on every sensor. The fetcher reads the same path from its own side of the volume.
JOB_DIR = Path(os.environ.get("HONEYLENS_STAGE_JOB_DIR", "/opt/logs/stage-jobs"))

# A decoy may propose at most this many jobs per rolling hour, counted in memory. It is a floor
# against a decoy tricked into dropping a flood; the fetcher enforces its own authoritative
# per-host and per-URL limits regardless of what arrives here. A rolling window, not a
# process-lifetime total: hp-express runs for weeks, and a lifetime cap would silently stop
# queueing after the first burst and never recover until a restart.
MAX_JOBS_PER_WINDOW = int(os.environ.get("HONEYLENS_STAGE_SUBMIT_CAP", "64"))
SUBMIT_WINDOW_SECONDS = float(os.environ.get("HONEYLENS_STAGE_SUBMIT_WINDOW", "3600"))

# Only these request headers are allowed to travel with a job. The point of the fetcher is to
# reproduce the *payload's own* fetch (a loader that sets a specific User-Agent to get past a
# gate), not to let arbitrary header content reach an external host. Everything else is dropped.
_ALLOWED_HEADERS = frozenset({"user-agent", "accept", "accept-encoding", "accept-language"})

_URL_RE = re.compile(r"^https?://", re.IGNORECASE)

# A literal http(s) URL anywhere in a hostile body (a `curl … | sh`, a `wget`, a config line).
_LITERAL_URL = re.compile(rb"https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{3,512}")
# Node's `http.request({host:'x', port:80, path:'/y'})` — the React2Shell fetch-and-pipe form,
# which names host and path separately rather than a URL. Port is optional.
_NODE_REQUEST = re.compile(
    rb"""host\s*:\s*['"]([A-Za-z0-9.\-]{3,255})['"]"""
    rb"""(?:[^}]*?port\s*:\s*(\d{1,5}))?"""
    rb"""[^}]*?path\s*:\s*['"](/[^'"]{0,512})['"]""",
    re.IGNORECASE | re.DOTALL,
)

# Trailing punctuation a URL regex greedily eats from surrounding JSON/script.
_URL_TRIM = "\"'`),;]}>\\"

MAX_URLS_PER_BODY = int(os.environ.get("HONEYLENS_STAGE_URLS_PER_BODY", "4"))

# Hosts that appear in bodies as boilerplate, never as a second stage: XML/SOAP namespaces,
# schema registries, well-known docs. A SOAP request with a dozen `xmlns="http://www.w3.org/..."`
# attributes would otherwise burn the submit budget on URLs that serve a DTD. Matched on the
# registered host and any subdomain of it.
_BORING_HOSTS = frozenset(
    {
        "w3.org",
        "xmlsoap.org",
        "schema.org",
        "schemas.microsoft.com",
        "purl.org",
        "relaxng.org",
        "docbook.org",
        "oasis-open.org",
        "java.sun.com",
        "xml.org",
        "xml.apache.org",
        "ns.adobe.com",
        "iptc.org",
        "openoffice.org",
        "example.com",
        "example.org",
        "localhost",
    }
)


def _host_of(url: str) -> str | None:
    """The hostname of a URL, or None if it does not parse. Never raises.

    Touches ``.port`` as well as ``.hostname``: an out-of-range port (``http://h:99999/a``) only
    raises when ``.port`` is read, and we want such a URL rejected here, not queued and then
    discarded by the fetcher.
    """
    try:
        parts = urlsplit(url)
        _ = parts.port  # forces the out-of-range check
        return (parts.hostname or "").lower() or None
    except ValueError:
        return None


def _is_boring(host: str) -> bool:
    return any(host == h or host.endswith("." + h) for h in _BORING_HOSTS)


# A rolling record of submit times, for the per-window cap.
_submit_times: list[float] = []


def candidate_urls(body: bytes) -> list[str]:
    """Second-stage URLs an attacker named in a request body, deduplicated and bounded.

    Finds literal ``http(s)://`` URLs and Node ``http.request({host,port,path})`` forms. It does
    not judge whether a URL is malicious — that is the fetcher's and the analyst's job; it only
    pulls out what was named. Pure parsing, no network.
    """
    if not body:
        return []
    found: list[str] = []
    seen: set[str] = set()

    def _add(url: str) -> None:
        url = url.strip().rstrip(_URL_TRIM)
        if not _URL_RE.match(url) or url in seen:
            return
        host = _host_of(url)
        # Skip what does not parse (a greedy match like `http://[bad/a`) and boilerplate hosts.
        if host is None or _is_boring(host):
            return
        seen.add(url)
        found.append(url)

    for m in _LITERAL_URL.finditer(body):
        _add(m.group(0).decode("latin-1", "replace"))
    for m in _NODE_REQUEST.finditer(body):
        host = m.group(1).decode("latin-1", "replace")
        port = m.group(2).decode("latin-1", "replace") if m.group(2) else ""
        path = m.group(3).decode("latin-1", "replace")
        netloc = f"{host}:{port}" if port and port not in {"80", "443"} else host
        scheme = "https" if port == "443" else "http"
        _add(f"{scheme}://{netloc}{path}")
        if len(found) >= MAX_URLS_PER_BODY:
            break
    return found[:MAX_URLS_PER_BODY]


_LOADER_UA = (
    (re.compile(rb"\bcurl\b", re.IGNORECASE), "curl/7.88.1"),
    (re.compile(rb"\bwget\b", re.IGNORECASE), "Wget/1.21.3"),
    (
        re.compile(rb"Invoke-WebRequest|powershell|IWR\b", re.IGNORECASE),
        "Mozilla/5.0 (Windows NT 10.0) WindowsPowerShell/5.1.19041",
    ),
    (
        re.compile(rb"python-requests|\brequests\.get\b|urllib", re.IGNORECASE),
        "python-requests/2.31.0",
    ),
    (re.compile(rb"http\.request|require\(['\"]https?['\"]\)|\bnode\b", re.IGNORECASE), "node"),
)


def loader_user_agent(body: bytes) -> str:
    """Guess the User-Agent the loader in ``body`` would have sent.

    The point of the fetcher is to reproduce the *loader's own* request so a gate that keys on the
    User-Agent lets it through. A `curl … | sh` wants a curl UA, a Node `http.request` wants
    ``node``. Falls back to ``node`` — the React2Shell fetch-and-pipe is the case that motivated
    this and names no tool.
    """
    for pattern, ua in _LOADER_UA:
        if pattern.search(body or b""):
            return ua
    return "node"


def _safe_headers(headers: dict | None) -> dict[str, str]:
    out: dict[str, str] = {}
    for key, value in (headers or {}).items():
        lk = str(key).strip().lower()
        if lk in _ALLOWED_HEADERS and value is not None:
            # One line, bounded: a header is a single short token here, never a body.
            out[lk] = str(value).replace("\r", "").replace("\n", "")[:256]
    return out


def submit(
    url: str,
    *,
    source: str,
    event_id: str | None = None,
    headers: dict | None = None,
    reason: str = "",
) -> str | None:
    """Drop a fetch job for ``url``. Returns the job id, or ``None`` if nothing was written.

    ``source`` is the decoy that saw the URL (``honeypot-express`` …); it is recorded on the
    result so a stored sample can be traced to the request that named it. ``reason`` is a short
    free-text tag (e.g. the rule that matched). Nothing here fetches; the fetcher decides whether
    the URL is allowed at all.
    """
    if not url or not _URL_RE.match(url):
        return None
    # Parse once, defensively: a greedy regex match can hand us `http://[bad/a`, on which urlsplit
    # raises ValueError. If this were not caught the caller (a decoy connection handler) would die
    # before it logged the attack, turning a dropped connection into an oracle for the feature.
    host = _host_of(url)
    if host is None:
        return None

    now = time.time()
    _submit_times[:] = [t for t in _submit_times if now - t < SUBMIT_WINDOW_SECONDS]
    if len(_submit_times) >= MAX_JOBS_PER_WINDOW:
        logger.warning(
            "stage-fetch submit cap reached (%d/%.0fs); dropping job for %s",
            MAX_JOBS_PER_WINDOW,
            SUBMIT_WINDOW_SECONDS,
            host,
        )
        return None

    # The job id is derived from the URL and the second, so the same URL seen twice in the same
    # second collapses to one file and the fetcher's dedup does the rest.
    job_id = hashlib.sha256(f"{url}|{int(now)}".encode()).hexdigest()[:24]
    job = {
        "job_id": job_id,
        "url": url,
        "headers": _safe_headers(headers),
        "source": str(source),
        "event_id": event_id,
        "reason": str(reason)[:200],
        "created": time.time(),
    }
    try:
        JOB_DIR.mkdir(parents=True, exist_ok=True)
        tmp = JOB_DIR / f".{job_id}.tmp"
        # Write to a dotfile, then rename: the fetcher's directory scan never sees a half-written
        # job, and its glob skips dotfiles.
        tmp.write_text(json.dumps(job, ensure_ascii=True, separators=(",", ":")))
        tmp.rename(JOB_DIR / f"{job_id}.json")
    except OSError as exc:
        logger.error("cannot drop stage-fetch job: %s", exc)
        return None
    _submit_times.append(now)
    logger.info("[STAGE-FETCH] queued %s for %s (%s)", job_id, host, source)
    return job_id


def reset_for_tests() -> None:
    """Clear the per-window submit record. Test-only."""
    _submit_times.clear()
