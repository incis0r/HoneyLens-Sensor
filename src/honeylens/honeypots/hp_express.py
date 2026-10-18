"""
honeypots/hp_express.py — Node/Express JSON API decoy
======================================================
Bait for NODE2SHELL / CVE-2026-111497, the out-of-bounds write in Node's Brotli decoder. The
bug is reachable because Express 5 with body-parser 2 inflates a ``Content-Encoding: br``
request body by default, so an operator who fingerprints before firing needs to believe there
is a Node service here. Measured 2026-10-30 and again 2026-11-01: the fleet has recorded zero
Brotli-encoded request bodies, and it also offers no Node surface at all -- so the zero is a
statement about our bait, not only about the traffic. This decoy is the half of that result we
can change. Option 2 of the NODE2SHELL review of 30 October §5.

What makes it look like Express, all of it observable in a real `express()` app with no routes:

* ``X-Powered-By: Express`` -- on by default in Express, and the single most-fingerprinted header.
* An Express-shaped 404: ``Cannot GET /path`` in a ``<pre>`` block, with
  ``Content-Security-Policy: default-src 'none'`` and ``X-Content-Type-Options: nosniff``.
  That trio comes from ``finalhandler`` and is hard to fake by accident.
* A weak ``ETag`` (``W/"len-hash"``) on JSON responses, which is Express's default etag mode.
* ``Vary: Accept-Encoding``, and a JSON index that states the API accepts compressed bodies.
* A compressed request body is answered the way a server that inflated it answers: ``200`` with
  a plausible ack, not ``415``. A ``415`` tells a careful operator the body was never inflated,
  and the whole point of the bait is that it looks like it was.

What it deliberately does not do:

* **It never decompresses anything.** The compressed bytes are captured verbatim and stored.
  Decoding attacker input buys nothing here -- the verdict comes from the header -- and running
  any decoder over a payload crafted to break a decoder is not a thing to do on a sensor.
* **It emits no verdict of its own.** A decoy verdict suppresses the central classifier for that
  event entirely (``ingest/honeypot.py::_attack_hits`` -- "neither overridden nor supplemented"),
  which in 2026-10-26 cost twenty PHP2Shell events their PHP2Shell tag because the nginx decoy
  had already answered with its own. The ``node2shell_brotli_request_body`` rule in the central
  registry does the labelling, so everything else in the body still gets classified too.
* **It does not answer like a patched decoder.** Replying ``ERR__ERROR_FORMAT_BLOCK_SWITCH`` to
  a malformed Brotli body would tell the operator they found a Node service and that it is
  patched, which is option 3 of the review -- a deception decision, outside the passive lane,
  and not what was chosen.

Run standalone:  python -m honeylens.honeypots.hp_express
"""

from __future__ import annotations

import base64
import hashlib
import os
import time
from email.utils import formatdate

from honeylens.honeypots import http_wire, stage_fetch
from honeylens.honeypots._base import BaseHoneypot, log_event
from honeylens.honeypots.body_capture import capture as capture_body

#: Request-body encodings Express 5 + body-parser 2 will inflate. `br` is the one that matters;
#: the others are here so the event says which of them arrived rather than just "compressed".
INFLATED_ENCODINGS = ("br", "gzip", "deflate")


def _stage_fetch_enabled() -> bool:
    """Whether this decoy should queue the second-stage URLs it sees for the fetcher.

    OFF unless ``HONEYLENS_STAGE_FETCH`` is set in the decoy's environment (the quadlet emits it
    per host, like the WAF canary). Even when ON the decoy only *queues* a job; it never fetches,
    and nothing is fetched without the ``hp-tor`` and ``stage-fetcher`` containers running.
    """
    return os.environ.get("HONEYLENS_STAGE_FETCH", "").strip().lower() in {"1", "true", "yes", "on"}


class ExpressHoneypot(BaseHoneypot):
    PROTOCOL = "express"
    DEFAULT_PORT = 3000
    TTL_PROFILE = "linux"

    def __init__(self):
        super().__init__()
        self.powered_by = self.profile.get("powered_by", "Express")
        self.service_name = self.profile.get("service_name", "api")
        self.service_version = self.profile.get("service_version", "1.4.2")

    # ------------------------------------------------------------------ parse
    # Reading and parsing live in honeypots/http_wire.py, shared with the canary collector.
    _parse_request = staticmethod(http_wire.parse_request)

    @staticmethod
    def declared_encodings(headers: dict) -> list[str]:
        """Which inflatable encodings the request declares on its own body, in header order.

        Only ``Content-Encoding`` counts. ``Accept-Encoding`` is what the client will *accept*
        back and is present on thousands of ordinary requests a day -- reading it as the body's
        encoding is the mistake that turns the whole fleet into a false positive.
        """
        raw = (headers.get("content-encoding") or "").lower()
        if not raw:
            return []
        tokens = [t.strip() for t in raw.split(",")]
        return [t for t in tokens if t in INFLATED_ENCODINGS]

    # -------------------------------------------------------------- response
    @staticmethod
    def _etag(body: bytes) -> str:
        """Express's default weak etag: length in hex, then a base64 digest, as `W/"len-hash"`."""
        # SHA-1 because that is what Express's etag uses. usedforsecurity=False says so to
        # the interpreter and to the scanners: the value is a cache tag we are imitating,
        # not a hash anything trusts.
        digest = hashlib.sha1(body, usedforsecurity=False).digest()
        tag = base64.b64encode(digest)[:27].decode()
        return f'W/"{len(body):x}-{tag}"'

    def _respond(self, status: str, body: bytes, content_type: str, extra: str = "") -> bytes:
        return (
            f"HTTP/1.1 {status}\r\n"
            f"X-Powered-By: {self.powered_by}\r\n"
            f"Content-Type: {content_type}\r\n"
            f"Content-Length: {len(body)}\r\n"
            f"Vary: Accept-Encoding\r\n"
            f"ETag: {self._etag(body)}\r\n"
            f"Date: {formatdate(time.time(), usegmt=True)}\r\n"
            f"Connection: keep-alive\r\n"
            f"Keep-Alive: timeout=5\r\n"
            f"{extra}"
            f"\r\n"
        ).encode() + body

    def _index(self) -> bytes:
        body = (
            f'{{"name":"{self.service_name}","version":"{self.service_version}","status":"ok",'
            '"endpoints":["/api/v1/health","/api/v1/events","/api/v1/import"],'
            '"accepts":{"content-encoding":["br","gzip","deflate"],"content-type":'
            f'["application/json"]}},"uptime":{int(time.monotonic())}}}'
        )
        return self._respond("200 OK", body.encode(), "application/json; charset=utf-8")

    def _ack(self, encodings: list[str]) -> bytes:
        """What a server that inflated the body answers. Says nothing about what was in it."""
        body = '{"accepted":true,"encoding":"%s"}' % (encodings[0] if encodings else "identity")
        return self._respond("200 OK", body.encode(), "application/json; charset=utf-8")

    def _not_found(self, method: str | None, path: str | None) -> bytes:
        """finalhandler's 404, including the two headers Express sends with it."""
        shown = (path or "/").replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
        body = (
            "<!DOCTYPE html>\n"
            '<html lang="en">\n<head>\n<meta charset="utf-8">\n'
            "<title>Error</title>\n</head>\n<body>\n"
            f"<pre>Cannot {(method or 'GET').upper()} {shown}</pre>\n"
            "</body>\n</html>\n"
        ).encode()
        return self._respond(
            "404 Not Found",
            body,
            "text/html; charset=utf-8",
            extra="Content-Security-Policy: default-src 'none'\r\nX-Content-Type-Options: nosniff\r\n",
        )

    # -------------------------------------------------------------- handler
    MAX_HEADER_BYTES = http_wire.MAX_HEADER_BYTES

    async def _read_request(self, reader) -> bytes:
        return await http_wire.read_request(reader, self.MAX_HEADER_BYTES)

    async def handle_connection(self, reader, writer, peer):
        data = await self._read_request(reader)
        if not data:
            return

        req = self._parse_request(data)
        hdrs = req["headers"]
        body_raw = req["body_raw"]
        encodings = self.declared_encodings(hdrs)

        event: dict = {
            "phase": "request",
            "method": req["method"],
            "path": req["path"],
            "query_string": req["query_string"],
            "http_version": req["version"],
            "user_agent": hdrs.get("user-agent"),
            "host": hdrs.get("host"),
            "content_type": hdrs.get("content-type"),
            "content_encoding": hdrs.get("content-encoding"),
            "headers": hdrs,
            "dst_port": self.port,
            # Verbatim and undecoded. A Brotli body is binary, so body_capture base64s it.
            **capture_body(body_raw, req["path"] or "", hdrs.get("content-type", ""), headers=hdrs),
        }
        if encodings:
            # Named explicitly so a hunt does not have to re-parse the header list, and so the
            # event says which encoding arrived rather than merely that one did.
            event["body_encodings"] = encodings
            event["brotli_body"] = "br" in encodings

        # A fetch-and-pipe payload (React2Shell's `http.request(...)` form, a `curl|sh` line)
        # names a second-stage URL. Queue it for the fetcher — which pulls it over Tor, in its
        # own container, and stores it encrypted. This decoy never fetches and never sees the
        # result; it only records which URLs it handed off. Off unless enabled per host.
        if body_raw and _stage_fetch_enabled():
            # Belt and braces around the submit side: this must never raise into the connection
            # handler. A failure here that escaped would drop the TCP connection before the event
            # below is logged, which both loses the attack and signals to the operator that the
            # feature is on. submit() is already defensive; this guarantees it.
            try:
                ua = stage_fetch.loader_user_agent(body_raw)
                queued = []
                for url in stage_fetch.candidate_urls(body_raw):
                    job = stage_fetch.submit(
                        url,
                        source=f"honeypot-{self.PROTOCOL}",
                        event_id=event.get("event_id"),
                        headers={"user-agent": ua},  # matched to the loader in the body
                        reason="express_body_stage_url",
                    )
                    if job:
                        queued.append({"url": url, "job_id": job})
                if queued:
                    event["stage_fetch_queued"] = queued
            except Exception as exc:  # pragma: no cover - defensive, submit() does not raise
                self.logger.warning("[EXPRESS] stage-fetch submit skipped: %s", exc)

        # No attack_type from here: a decoy verdict switches the central classifier off for this
        # event, and the rule that names this vector lives in the central registry
        # (node2shell_brotli_request_body). Keep the raw bytes whenever a body arrived -- for a
        # compressed body the bytes ARE the evidence and the parse is not.
        log_event(self.PROTOCOL, peer, event, proto="HTTP", raw=data if body_raw else None)

        self.logger.info(
            "[EXPRESS] %s:%d %s %s%s",
            peer[0],
            peer[1],
            req["method"] or "?",
            (req["path"] or "/")[:80],
            f" body={len(body_raw)}B enc={','.join(encodings)}" if encodings else "",
        )

        path = (req["path"] or "/").split("?", 1)[0]
        if body_raw:
            writer.write(self._ack(encodings))
        elif path in ("/", "/api/v1/health"):
            writer.write(self._index())
        else:
            writer.write(self._not_found(req["method"], req["path"]))
        await writer.drain()


if __name__ == "__main__":
    ExpressHoneypot().run()
