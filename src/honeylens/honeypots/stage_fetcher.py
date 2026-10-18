"""honeypots/stage_fetcher.py — the one container that fetches attacker-staged payloads, over Tor.

The decoys see second-stage URLs in the bodies attackers send them; none of them fetches. They
drop a job (``stage_fetch.submit``) into a shared directory, and this daemon — alone on the
sensor — fetches it. Two properties make that safe to run on an internet-exposed sensor:

* **It is the only process with a route out.** It reaches the network *only* through the Tor
  SOCKS proxy in the ``hp-tor`` container, on an internal podman network that no decoy joins.
  A compromised decoy therefore still cannot reach the internet: it has a drop directory, not a
  socket. This daemon publishes no port and accepts no connection; its only input is job files.
* **It never hands the bytes back.** The result it writes to the event sink carries a hash, a
  size, the content type and the response's own headers — never the body. The body is stored
  encrypted at rest in a quarantine directory the decoys do not mount. So a decoy cannot be used
  to read what a fetch returned, and the payload never travels back through the request that
  named it.

What it will not do, by construction:

* No redirects (one request, one response), so a fetch cannot be bounced to a new host.
* No literal private, loopback, link-local or reserved IP as the target host — defence in depth
  behind Tor, which does not route them anyway — so the fetcher cannot be aimed at our own
  infrastructure or the sensor's neighbours.
* No decoding. The response body is stored exactly as it arrived (chunked framing and
  content-encoding included, recorded but not interpreted): running a decoder over bytes crafted
  to break a decoder is the thing a collector must not do. The hash is over the stored bytes.
* A hard size cap enforced during the read, a timeout, and a per-host and per-URL rate limit, so
  one job cannot become a flood or a disk-fill.

Run:  python -m honeylens.honeypots.stage_fetcher
"""

from __future__ import annotations

import ipaddress
import json
import logging
import os
import re
import socket
import ssl
import time
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

from cryptography.fernet import Fernet

from honeylens.honeypots.sink import build_record, write_record
from honeylens.honeypots.stage_fetch import JOB_DIR

logger = logging.getLogger("honeylens.stage_fetcher")

# The Tor SOCKS endpoint, on the internal network. socks5h semantics (the proxy resolves the
# name) are the only mode used: the fetcher never resolves a target itself, so a hostile name
# cannot be turned into a DNS lookup from the sensor.
SOCKS_HOST = os.environ.get("HONEYLENS_STAGE_SOCKS_HOST", "hp-tor")
SOCKS_PORT = int(os.environ.get("HONEYLENS_STAGE_SOCKS_PORT", "9050"))

QUARANTINE_DIR = Path(os.environ.get("HONEYLENS_STAGE_QUARANTINE", "/var/lib/honeylens/quarantine"))
# The Fernet key that encrypts samples at rest, generated on first start in the identity volume.
KEY_PATH = Path(
    os.environ.get("HONEYLENS_STAGE_KEY", "/var/lib/honeylens/identity/stage-fetch.key")
)

MAX_BYTES = int(os.environ.get("HONEYLENS_STAGE_MAX_BYTES", str(8 * 1024 * 1024)))
TIMEOUT = float(os.environ.get("HONEYLENS_STAGE_TIMEOUT", "90"))
POLL_SECONDS = float(os.environ.get("HONEYLENS_STAGE_POLL", "5"))
# A URL already fetched is not fetched again within this window (its hash is remembered).
DEDUP_SECONDS = float(os.environ.get("HONEYLENS_STAGE_DEDUP", "3600"))
# At most this many fetches to one host in a rolling minute.
PER_HOST_PER_MIN = int(os.environ.get("HONEYLENS_STAGE_PER_HOST_PER_MIN", "6"))

SOURCE = "stage-fetcher"


def _load_key() -> Fernet:
    """Load the at-rest key, creating it on first start (0600, in the identity volume)."""
    try:
        if KEY_PATH.exists():
            return Fernet(KEY_PATH.read_bytes().strip())
        KEY_PATH.parent.mkdir(parents=True, exist_ok=True)
        key = Fernet.generate_key()
        # Write 0600 before the bytes land: the key must never be group/other readable.
        fd = os.open(KEY_PATH, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(key)
        return Fernet(key)
    except OSError as exc:
        logger.error("cannot load/create stage-fetch key: %s", exc)
        raise


def _host_is_forbidden(host: str) -> bool:
    """True if the target host is one we must never fetch (ours, reserved, or a hidden service).

    For a literal IP the test is simply "not globally routable" — that covers RFC1918, loopback,
    link-local, reserved, multicast, the unspecified address and CGNAT (100.64.0.0/10) in one
    rule. For a name we reject a hidden service (``.onion``), ``localhost``, and the integer/hex
    IP shorthands (``http://2130706433``, ``http://0x7f000001``, ``http://127.1``) that
    ``ip_address`` does not parse but a C resolver's ``inet_aton`` would — a real domain ends in
    an alphabetic TLD, these do not. Everything else is a name Tor resolves.
    """
    h = (host or "").strip().lower().strip(".")
    if not h:
        return True
    try:
        ip = ipaddress.ip_address(h)
    except ValueError:
        if h == "localhost" or h.endswith(".localhost") or h.endswith(".onion"):
            return True
        # A routable domain has a dot and an all-alphabetic (or punycode xn--) TLD. This rejects
        # every inet_aton integer/hex form a resolver would accept as an IP -- 2130706433,
        # 0x7f000001, 127.1, and the mixed 127.0.0.0x1 whose last label "0x1" is not a real TLD.
        tld = h.rsplit(".", 1)[-1] if "." in h else ""
        return not (tld.isalpha() or tld.startswith("xn--"))
    return not ip.is_global


def _socks5_connect(host: str, port: int, timeout: float) -> socket.socket:
    """Open a TCP tunnel to ``host:port`` through the SOCKS5 proxy, name resolved by the proxy."""
    sock = socket.create_connection((SOCKS_HOST, SOCKS_PORT), timeout=timeout)
    try:
        sock.settimeout(timeout)
        sock.sendall(b"\x05\x01\x00")  # VER5, 1 method, NO-AUTH
        if sock.recv(2) != b"\x05\x00":
            raise OSError("SOCKS5 greeting refused")
        name = host.encode("idna") if host else b""
        if len(name) > 255:
            raise OSError("hostname too long for SOCKS5")
        req = b"\x05\x01\x00\x03" + bytes([len(name)]) + name + port.to_bytes(2, "big")
        sock.sendall(req)
        reply = _recv_exact(sock, 4)
        if reply[1] != 0x00:
            raise OSError(f"SOCKS5 connect failed (reply {reply[1]})")
        atyp = reply[3]
        # Drain the bound address so the stream is positioned at the start of the tunnel.
        if atyp == 0x01:
            _recv_exact(sock, 4 + 2)
        elif atyp == 0x04:
            _recv_exact(sock, 16 + 2)
        elif atyp == 0x03:
            ln = _recv_exact(sock, 1)[0]
            _recv_exact(sock, ln + 2)
        else:
            raise OSError("SOCKS5 unknown address type in reply")
        return sock
    except Exception:
        sock.close()
        raise


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise OSError("SOCKS5 connection closed early")
        buf += chunk
    return bytes(buf)


@dataclass
class FetchResult:
    status: int | None
    headers: dict[str, str]
    body: bytes
    truncated: bool
    tls_fingerprint: str | None


# The only request headers the fetcher will send, re-checked here regardless of what the job
# file carried: the submit side allowlists them too, but the fetcher does not trust the job —
# the drop directory is a shared volume, so a job could be written by something other than a
# decoy. Defence lives at the socket, where the request line is built.
_SENDABLE_HEADERS = frozenset({"user-agent", "accept", "accept-encoding", "accept-language"})


def _clean_header_value(value: str) -> str | None:
    """A header value with no CR, LF or NUL, bounded; None if it is not a str."""
    if not isinstance(value, str):
        return None
    if "\r" in value or "\n" in value or "\x00" in value:
        return None
    return value[:256]


def _fetch(url: str, headers: dict[str, str], timeout: float) -> FetchResult:
    """One GET over Tor. Bounded, no redirect, body stored verbatim (undecoded)."""
    parts = urlsplit(url)
    host = parts.hostname or ""
    if _host_is_forbidden(host):
        raise OSError(f"refusing forbidden target host {host!r}")
    # The host and port go into the Host header, and the host into SNI: a control character in
    # either would let a crafted job inject a header. Validate both like the path.
    if any(c.isspace() or ord(c) < 0x20 or ord(c) == 0x7F for c in host):
        raise OSError("refusing target host with whitespace or control characters")
    port = parts.port or (443 if parts.scheme == "https" else 80)
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    if any(c.isspace() or ord(c) < 0x20 or ord(c) == 0x7F for c in path):
        raise OSError("refusing target path with whitespace or control characters")

    # Re-apply the header allowlist and strip CR/LF/NUL here, not only on the submit side.
    safe_headers: dict[str, str] = {}
    for key, value in (headers or {}).items():
        lk = str(key).strip().lower()
        clean = _clean_header_value(value)
        if lk in _SENDABLE_HEADERS and clean is not None:
            safe_headers[lk.title()] = clean

    # One deadline for the whole fetch -- the connect, the TLS handshake and the read all draw
    # from it -- so a single tarpit cannot hold the one-at-a-time run_once() loop for three times
    # the timeout. Each step is given the time remaining, never a fresh `timeout`.
    deadline = time.monotonic() + timeout

    def _left() -> float:
        return deadline - time.monotonic()

    sock = _socks5_connect(host, port, max(0.1, _left()))
    tls_fp = None
    try:
        if parts.scheme == "https":
            # No verification: the goal is to collect whatever the staging host returns, which is
            # routinely self-signed or hostless. The certificate is recorded as an IOC instead of
            # trusted. This socket carries no secret of ours; it only reads.
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            sock.settimeout(max(0.1, _left()))
            sock = ctx.wrap_socket(sock, server_hostname=host)
            der = sock.getpeercert(binary_form=True)
            if der:
                import hashlib

                tls_fp = hashlib.sha256(der).hexdigest()

        # HTTP/1.0, deliberately: an HTTP/1.1 request invites `Transfer-Encoding: chunked`, and
        # since we store the body undecoded the saved ELF would be laced with chunk-size lines and
        # its sha256 would match nothing in VirusTotal/MalwareBazaar. By RFC a server must not
        # chunk to an HTTP/1.0 client; it sends the raw bytes and closes. The Host header is kept
        # (name-based vhosts), with the port when non-default, and IPv6 bracketed.
        host_hdr = f"[{host}]" if ":" in host else host
        if port not in (80, 443):
            host_hdr = f"{host_hdr}:{port}"
        sent_headers = {"Host": host_hdr, "Connection": "close", **safe_headers}
        request = f"GET {path} HTTP/1.0\r\n"
        request += "".join(f"{k}: {v}\r\n" for k, v in sent_headers.items())
        request += "\r\n"
        sock.sendall(request.encode("latin-1", "replace"))

        raw = bytearray()
        truncated = False
        while len(raw) <= MAX_BYTES:
            if _left() <= 0:
                break
            try:
                sock.settimeout(_left())
                chunk = sock.recv(65536)
            except (TimeoutError, OSError):
                break
            if not chunk:
                break
            raw += chunk
        if len(raw) > MAX_BYTES:
            truncated = True
            raw = raw[:MAX_BYTES]
    finally:
        try:
            sock.close()
        except OSError:
            pass

    return _split_response(bytes(raw), tls_fp, truncated)


def _split_response(raw: bytes, tls_fp: str | None, truncated: bool) -> FetchResult:
    """Split an HTTP response into head and body, or treat the whole thing as body.

    A dropper on a raw TCP listener can send the payload with no HTTP preamble, or with a bare
    ``\\n\\n`` separator. Only split off a header block when the bytes actually begin with an
    HTTP status line; otherwise the whole response is the body (status None), so a headerless
    payload is stored whole rather than swallowed into the head and saved as zero bytes.
    """
    if raw.startswith(b"HTTP/"):
        sep = b"\r\n\r\n" if b"\r\n\r\n" in raw else (b"\n\n" if b"\n\n" in raw else None)
        if sep is not None:
            head, _, body = raw.partition(sep)
            # _parse_head splits on CRLF; normalise only a bare-LF head so a CRLF one is untouched.
            if b"\r\n" not in head:
                head = head.replace(b"\n", b"\r\n")
            status, resp_headers = _parse_head(head)
            return FetchResult(status, resp_headers, body, truncated, tls_fp)
    return FetchResult(None, {}, raw, truncated, tls_fp)


def _parse_head(head: bytes) -> tuple[int | None, dict[str, str]]:
    lines = head.split(b"\r\n")
    status: int | None = None
    headers: dict[str, str] = {}
    if lines and lines[0].startswith(b"HTTP/"):
        try:
            status = int(lines[0].split(b" ", 2)[1])
        except (IndexError, ValueError):
            status = None
    for line in lines[1:]:
        if b":" in line:
            k, _, v = line.partition(b":")
            key = k.decode("latin-1", "replace").strip().lower()
            # Keep the handful of headers that describe the body; a staging host's headers can
            # be an IOC, but we do not need (and will not store) all of them.
            if key in {
                "content-type",
                "content-length",
                "content-encoding",
                "transfer-encoding",
                "server",
                "location",
                "last-modified",
                "etag",
            }:
                headers[key] = v.decode("latin-1", "replace").strip()[:256]
    return status, headers


class _RateLimiter:
    """Per-host rolling-minute counter and per-URL-hash dedup. In memory; resets on restart."""

    def __init__(self) -> None:
        self._host_hits: dict[str, list[float]] = {}
        self._url_seen: dict[str, float] = {}

    def url_recently_done(self, url_hash: str) -> bool:
        ts = self._url_seen.get(url_hash)
        return ts is not None and (time.time() - ts) < DEDUP_SECONDS

    def host_over_limit(self, host: str) -> bool:
        now = time.time()
        hits = [t for t in self._host_hits.get(host, []) if now - t < 60]
        self._host_hits[host] = hits
        return len(hits) >= PER_HOST_PER_MIN

    def record_attempt(self, host: str) -> None:
        """Count one fetch attempt against the host's rolling minute (before the fetch runs)."""
        self._host_hits.setdefault(host, []).append(time.time())

    def record_fetched(self, url_hash: str) -> None:
        """Remember a URL only once it has actually been fetched, so a failed fetch (a circuit
        still building, a dead exit) does not suppress every retry for the dedup window."""
        self._url_seen[url_hash] = time.time()


# A cap on the whole quarantine directory. One payload stored once (by content hash) is cheap,
# but a botnet serving the same 8 MiB miner from 200 rotating exits must not fill the disk; past
# this, new distinct samples are dropped (the result event still records the hash and size).
QUARANTINE_MAX_BYTES = int(os.environ.get("HONEYLENS_STAGE_QUARANTINE_MAX", str(2 * 1024**3)))

# A file stem under our control. ``sha`` is a sha256 hex digest the fetcher computed over the
# body, so it is already clean; this rejects anything that is not, rather than trust it into a
# path (the sha comes from our own code, but the guard is cheap).
_HEX = re.compile(r"[0-9a-f]{64}")


def _quarantine_bytes() -> int:
    try:
        return sum(p.stat().st_size for p in QUARANTINE_DIR.glob("*.bin.enc"))
    except OSError:
        return 0


def _store_sample(fernet: Fernet, sha: str, body: bytes) -> str | None:
    """Encrypt the body at rest under its content hash; return the path, or None if not stored.

    Named by sha256, so the same payload from many sources is stored once. If the file already
    exists we keep the first copy. If the directory is at its cap, a new distinct sample is
    dropped — the result event still carries the hash and size, so nothing forensic is lost.
    """
    if not _HEX.fullmatch(sha or ""):
        raise OSError("refusing to store a sample under a non-hash name")
    QUARANTINE_DIR.mkdir(parents=True, exist_ok=True)
    path = (QUARANTINE_DIR / f"{sha}.bin.enc").resolve()
    if QUARANTINE_DIR.resolve() not in path.parents:
        raise OSError("refusing to store a sample outside the quarantine directory")
    if path.exists():
        return str(path)
    if _quarantine_bytes() >= QUARANTINE_MAX_BYTES:
        logger.warning(
            "[STAGE-FETCH] quarantine at cap; not storing %s (%d bytes)", sha[:12], len(body)
        )
        return None
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(fernet.encrypt(body))
    return str(path)


def process_job(job: dict, fernet: Fernet, limiter: _RateLimiter) -> dict | None:
    """Fetch one validated job and write its result event. Returns the record, or None if skipped.

    The returned/written record carries a hash, a size and the response's own headers — never
    the body. Nothing here is written back to the job directory.
    """
    import hashlib

    url = str(job.get("url") or "")
    try:
        parts = urlsplit(url)
        host = parts.hostname or ""
        port = parts.port or (443 if parts.scheme == "https" else 80)
    except ValueError:
        host, port, parts = "", 0, None
    if not url.lower().startswith(("http://", "https://")) or not host:
        logger.warning("[STAGE-FETCH] bad url in job %s", job.get("job_id"))
        return None
    url_hash = hashlib.sha256(url.encode()).hexdigest()

    base = {
        "phase": "stage_fetch",
        "job_id": job.get("job_id"),
        "url": url,
        "target_host": host,
        "submitted_by": job.get("source"),
        "origin_event_id": job.get("event_id"),
        "reason": job.get("reason"),
        "dst_port": port,
    }

    if limiter.url_recently_done(url_hash):
        return _emit(base | {"outcome": "deduplicated"})
    if limiter.host_over_limit(host):
        return _emit(base | {"outcome": "rate_limited"})

    # Count the attempt against the host now (rate limit), but remember the URL as done only after
    # it actually comes back, so a failed fetch does not dedup away every retry for an hour.
    limiter.record_attempt(host)
    try:
        result = _fetch(url, dict(job.get("headers") or {}), TIMEOUT)
    except Exception as exc:
        logger.info("[STAGE-FETCH] fetch failed for %s: %s", host, exc)
        return _emit(base | {"outcome": "fetch_failed", "error": str(exc)[:200]})
    limiter.record_fetched(url_hash)

    sha = hashlib.sha256(result.body).hexdigest()
    stored = _store_sample(fernet, sha, result.body) if result.body else None
    record = base | {
        "outcome": "fetched",
        "http_status": result.status,
        "bytes": len(result.body),
        "truncated": result.truncated,
        "sha256": sha,
        "content_type": result.headers.get("content-type"),
        "response_headers": result.headers,
        "tls_cert_sha256": result.tls_fingerprint,
        "stored_encrypted": stored,
    }
    logger.info(
        "[STAGE-FETCH] %s -> status=%s bytes=%d sha=%s",
        host,
        result.status,
        len(result.body),
        sha[:12],
    )
    return _emit(record)


def _emit(event: dict) -> dict:
    """Write the result to the sink as its own source. Body is never included."""
    # src_ip is 127.0.0.1, not the target and not 0.0.0.0: this is our own outbound fetch, and it
    # must never be counted as an external actor. Loopback is the honest address (the fetch came
    # from this host) and it is already excluded everywhere an attacker address would be used --
    # the attacker profiler and the blog publisher filter 127.0.0.0/8, and source_class marks it
    # internal; 0.0.0.0 is *deliberately* kept classifiable as an actor, so it would have leaked
    # into those. The target is in the event (``target_host``) as data.
    record = build_record(
        source=f"honeypot-{SOURCE}",
        honeypot=SOURCE,
        protocol="HTTP",
        peer=("127.0.0.1", 0),
        event=event,
        payload=f"stage-fetch {event.get('outcome')} {event.get('url')}"[:500],
        dst_port=event.get("dst_port") or 0,
    )
    write_record(record)
    return record


def _load_job(path: Path) -> dict | None:
    try:
        return json.loads(path.read_text())
    except (OSError, ValueError) as exc:
        logger.warning("[STAGE-FETCH] unreadable job %s: %s", path.name, exc)
        return None


def run_once(fernet: Fernet, limiter: _RateLimiter) -> int:
    """Claim and process every job currently in the drop directory. Returns the count handled."""
    claimed_dir = JOB_DIR / "claimed"
    claimed_dir.mkdir(parents=True, exist_ok=True)
    handled = 0
    for path in sorted(JOB_DIR.glob("*.json")):
        target = claimed_dir / path.name
        try:
            # Rename is the claim: a job is acted on at most once even if the scan overlaps.
            path.rename(target)
        except OSError:
            continue
        try:
            job = _load_job(target)
            if job is not None:
                process_job(job, fernet, limiter)
        finally:
            # Remove the claimed job: it lives on the shared log volume every decoy mounts, so
            # leaving it would let a compromised decoy read the URL history of every other
            # service. The result event (and the encrypted sample) are the durable record.
            target.unlink(missing_ok=True)
        handled += 1
    return handled


def main() -> int:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        stream=__import__("sys").stdout,
    )
    fernet = _load_key()
    limiter = _RateLimiter()
    logger.info("[STAGE-FETCH] watching %s, out via %s:%d", JOB_DIR, SOCKS_HOST, SOCKS_PORT)
    while True:
        try:
            run_once(fernet, limiter)
        except Exception as exc:
            logger.error("[STAGE-FETCH] loop error: %s", exc)
        time.sleep(POLL_SECONDS)


if __name__ == "__main__":
    raise SystemExit(main())
