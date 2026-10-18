"""
honeypots/hp_collector.py — canary collector
=============================================
One small HTTP listener that receives what the sensor's canaries ask for, so the callback has
an address of its own instead of depending on which decoy handed the canary out:

* behind a reverse proxy, as a path of an existing site (``/waf-canary-collector/…``);
* on any port, through DNAT to the port it binds.

A proxy may strip the prefix or keep it, and a DNAT rule has none, so nothing here depends on
the prefix. What it recognises is the last path segment:

* **an AI prompt-canary nonce** signed by this sensor (``ai_canary.collector_nonce``) — the
  instruction in a credential-like answer was obeyed. Verdict ``AI_AGENT_CALLBACK``, rule
  ``prompt_injection_canary_callback``; the event carries ``canary_nonce`` and the ingest
  ties it to the artefact that carried the canary (``intelligence/canary_store.py``).
* **a WAF-canary transaction id** this sensor issued (``deception_waf.verify_id``). Where the
  header carries its opt-in instruction (``WAF_CANARY_CALLBACK_URL`` set for this unit too)
  the id as a path is an obeyed instruction: verdict ``AI_AGENT_CALLBACK``, rule
  ``waf_canary_instruction_callback``. Where it does not, an id proves only that a header
  was read — every response carries one — so the event is annotated and gets no verdict
  from here. Either way it says whether the id came back from the address it was issued to.

Both are checked with the sensor's key and nothing else: no database, no shared memory, no
state. Everything that arrives is recorded, recognised or not — the central classifier still
reads the whole request (a reflected vendor name or an id in a header is its to label), and a
scanner that finds the port is an event like any other.

What it deliberately does not do:

* **It answers everything the same way** — one dull 404. A different answer for a callback
  that validates would be an oracle for which ids are ours.
* **It originates nothing.** No fetch, no redirect, no content.
* **It lets no limit decide whether evidence exists.** The AI canary's per-source rate limit
  bounds what is written to the canary registry; the request itself is still recorded, and
  says that it was limited.

Run standalone:  python -m honeylens.honeypots.hp_collector
"""

from __future__ import annotations

import os
import time
from email.utils import formatdate

from honeylens.honeypots import deception_waf, http_wire, proxy_protocol
from honeylens.honeypots._base import BaseHoneypot, log_event
from honeylens.honeypots.body_capture import capture as capture_body
from honeylens.intelligence import ai_canary

AI_RULE = "prompt_injection_canary_callback"
WAF_RULE = "waf_canary_instruction_callback"
VERDICT = "AI_AGENT_CALLBACK"

#: What of the callback's headers goes to the canary registry: enough to tell one agent
#: framework from another, bounded so a request cannot choose the size of the row.
_REGISTRY_HEADERS = 40
_REGISTRY_HEADER_CHARS = 512

_BODY = b'{"error":"not found"}'


def _last_segment(path: str | None) -> str:
    return (path or "").split("?", 1)[0].rstrip("/").rsplit("/", 1)[-1].lower()


def recognise(method: str, path: str, headers: dict, body: bytes, client: tuple) -> dict:
    """What this request is a callback to, as event fields; ``{}`` when it is neither.

    ``collector_match`` is always one of ``ai-nonce`` / ``waf-id``; ``verdict_rule`` is set
    when the event should carry the verdict (not set for a rate-limited AI callback).
    """
    nonce = ai_canary.collector_nonce(path)
    if nonce:
        fields = ai_canary.record_callback(method, path, headers, body, client)
        if fields is None:  # valid, and over the per-source limit for registry writes
            return {"collector_match": "ai-nonce", "canary_rate_limited": True}
        fields.pop("attack_type", None)  # the envelope carries the verdict in this format
        fields.pop("rule_name", None)
        fields["callback_headers"] = {
            str(k)[:64]: str(v)[:_REGISTRY_HEADER_CHARS]
            for k, v in list(headers.items())[:_REGISTRY_HEADERS]
        }
        return {**fields, "collector_match": "ai-nonce", "verdict_rule": AI_RULE}
    case = deception_waf.verify_id(_last_segment(path), client[0] if client else "")
    if case:
        found = {
            "collector_match": "waf-id",
            "action": "waf_canary_callback",
            "canary_type": "waf_header_instruction",
            "carrier": "http_response_header",
            "waf_id_prefix": _last_segment(path)[:8],
            "waf_id_source": case,
        }
        # Every response of every decoy carries a valid id, so an id alone proves only that
        # the header was read. It is an obeyed instruction — and a verdict — only on a sensor
        # that issues the instruction. Without one the request is recorded and annotated, and
        # the central classifier labels the returned id as it does on any decoy.
        if deception_waf.callback_base():
            found["verdict_rule"] = WAF_RULE
        return found
    return {}


class CollectorHoneypot(BaseHoneypot):
    PROTOCOL = "collector"
    DEFAULT_PORT = 28080
    TTL_PROFILE = "linux"

    def _answer(self, client_ip: str) -> bytes:
        response = (
            "HTTP/1.1 404 Not Found\r\n"
            "Content-Type: application/json\r\n"
            f"Content-Length: {len(_BODY)}\r\n"
            f"Date: {formatdate(time.time(), usegmt=True)}\r\n"
            "Connection: close\r\n"
            "\r\n"
        ).encode() + _BODY
        # The same appliance fronts this path as every other surface of the host.
        return deception_waf.apply_raw(response, client_ip)

    async def handle_connection(self, reader, writer, peer):
        data = await http_wire.read_request(reader)
        if not data:
            return
        req = http_wire.parse_request(data)
        hdrs = req["headers"]
        body_raw = req["body_raw"]
        # Behind the reverse proxy the peer is the proxy. Its X-Real-IP counts only when the
        # peer is the configured edge; from anyone else the header is the sender's to write.
        client_ip, origin = proxy_protocol.http_client_ip_with_origin(
            peer[0],
            peer[0],
            (hdrs.get("x-real-ip") or "").strip(),
            os.environ.get("HONEYLENS_HTTP_PROXY", "").strip(),
        )
        client = (client_ip, peer[1] if len(peer) > 1 else 0)

        event: dict = {
            "phase": "request",
            "method": req["method"],
            "path": req["path"],
            "query_string": req["query_string"],
            "http_version": req["version"],
            "user_agent": hdrs.get("user-agent"),
            "host": hdrs.get("host"),
            "headers": hdrs,
            "dst_port": self.port,
            **capture_body(body_raw, req["path"] or "", hdrs.get("content-type", ""), headers=hdrs),
        }
        if origin != proxy_protocol.ORIGIN_PEER:
            event["client_ip_from"] = origin

        found = recognise(req["method"] or "", req["path"] or "", hdrs, body_raw, client)
        rule = found.pop("verdict_rule", None)
        event.update(found)
        if rule:
            event["rule"] = rule
        log_event(
            self.PROTOCOL,
            client,
            event,
            attack_type=VERDICT if rule else None,
            severity="HIGH" if rule else None,
            proto="HTTP",
            raw=data if body_raw else None,
        )
        self.logger.info(
            "[COLLECTOR] %s %s %s%s",
            client_ip,
            req["method"] or "?",
            (req["path"] or "/")[:80],
            f" match={found.get('collector_match')}" if found else "",
        )
        writer.write(self._answer(client_ip))
        await writer.drain()


if __name__ == "__main__":
    CollectorHoneypot().run()
