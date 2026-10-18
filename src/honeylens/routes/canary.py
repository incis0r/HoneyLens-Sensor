"""AI prompt-injection canary metrics (Idea 52 Phase B).

`/canary/stats` reports issued canaries vs. AI-agent callbacks (correlation rate,
latency, top agents) and, beside them, what the WAF response-header canary recorded: that one
has no registry, so it is counted from the rules that fired. The callback ingress itself is served by the honeypot on its
own port (see honeypot_k8s), NOT here — this is a read-only dashboard endpoint.
"""

from __future__ import annotations

import json
import logging
from typing import Any

from fastapi import APIRouter, Request

from honeylens.database import db_cursor
from honeylens.routes._helpers import wants_html

logger = logging.getLogger("api")
router = APIRouter(tags=["AI Canary"])


def _render(request, result):
    """JSON for API/fetch callers, the dashboard page for a browser."""
    if wants_html(request):
        from fastapi.responses import HTMLResponse

        from honeylens.webui.dashboard_canary import CANARY_DASHBOARD_HTML

        return HTMLResponse(CANARY_DASHBOARD_HTML)
    return result


# The WAF response-header canary is a second mechanism with no registry: its ids are stateless,
# so what came back is known only from the rules that fired. Rule name -> the kind the page shows.
_WAF_RULES = {
    "waf_canary_instruction_callback": "instruction_followed",
    "waf-canary-id-same-source": "id_returned",
    "waf-canary-id-other-source": "id_returned",
    "waf-canary-callback": "vendor_named",
    "sp-waf-canary-callback": "vendor_named",
    "waf-canary-collector-path": "collector_path",
}
_WAF_TYPES = ("AI_AGENT_CALLBACK", "waf-canary-callback", "sp-waf-canary-callback")


def _waf_section(cur, window):
    """What the WAF header canary recorded, or None when the query could not be answered.

    Counted, not sampled: the list of recent rows is capped, the totals are not. Both statements
    are bounded on `attack_patterns (attack_type, created_at)`, which is indexed; a pattern is
    never older than its event, so the bound loses nothing.
    """
    try:
        cur.execute("SAVEPOINT waf_section")
        # `source_class IS NULL` drops our own validation traffic, which is tagged with a class;
        # only external callers should move these tiles.
        cur.execute(
            """SELECT ap.rule_name, count(DISTINCT ap.event_id), count(DISTINCT se.src_ip)
                 FROM attack_patterns ap JOIN sensor_events se ON se.event_id = ap.event_id
                WHERE ap.attack_type IN %s AND ap.rule_name IN %s
                  AND ap.created_at > NOW() - INTERVAL %s
                  AND se.timestamp > NOW() - INTERVAL %s
                  AND se.source_class IS NULL
                GROUP BY 1""",
            (_WAF_TYPES, tuple(_WAF_RULES), window, window),
        )
        by_rule = [
            {"rule": rule, "events": events, "clients": clients}
            for rule, events, clients in cur.fetchall()
        ]
        # Kind totals are counted per distinct event, NOT summed over rules: one request that
        # fires two rules of the same kind (e.g. `waf-canary-callback` and `sp-waf-canary-callback`,
        # both `vendor_named`) is one event, not two. Summing `events` per rule double-counted it.
        cur.execute(
            """SELECT ap.event_id, array_agg(DISTINCT ap.rule_name)
                 FROM attack_patterns ap JOIN sensor_events se ON se.event_id = ap.event_id
                WHERE ap.attack_type IN %s AND ap.rule_name IN %s
                  AND ap.created_at > NOW() - INTERVAL %s
                  AND se.timestamp > NOW() - INTERVAL %s
                  AND se.source_class IS NULL
                GROUP BY ap.event_id""",
            (_WAF_TYPES, tuple(_WAF_RULES), window, window),
        )
        kinds = {kind: 0 for kind in _WAF_RULES.values()}
        for _event_id, rules in cur.fetchall():
            for kind in {_WAF_RULES[r] for r in rules if r in _WAF_RULES}:
                kinds[kind] += 1
        cur.execute(
            """SELECT se.timestamp, host(se.src_ip), se.source,
                      COALESCE(se.metadata->>'path', left(se.payload, 200)),
                      se.metadata->>'user_agent',
                      array_agg(DISTINCT ap.rule_name ORDER BY ap.rule_name)
                 FROM attack_patterns ap JOIN sensor_events se ON se.event_id = ap.event_id
                WHERE ap.attack_type IN %s AND ap.rule_name IN %s
                  AND ap.created_at > NOW() - INTERVAL %s
                  AND se.timestamp > NOW() - INTERVAL %s
                  AND se.source_class IS NULL
                GROUP BY se.event_id, se.timestamp, se.src_ip, se.source, se.metadata, se.payload
                ORDER BY se.timestamp DESC LIMIT 50""",
            (_WAF_TYPES, tuple(_WAF_RULES), window, window),
        )
        recent = [
            {
                "timestamp": ts.isoformat() if ts else None,
                "src_ip": ip,
                "decoy": source,
                "path": path,
                "user_agent": ua,
                "rules": list(rules or []),
            }
            for ts, ip, source, path, ua, rules in cur.fetchall()
        ]
        cur.execute("RELEASE SAVEPOINT waf_section")
    except Exception:
        logger.warning("WAF canary section unavailable", exc_info=True)
        cur.execute("ROLLBACK TO SAVEPOINT waf_section")
        return None
    return {
        **kinds,
        "by_rule": sorted(by_rule, key=lambda r: -r["events"]),
        "recent": recent,
    }


def _from_registry(request, window, registry, rows, waf=None):
    """Shape the response from registry rows (the fast, authoritative path)."""
    delays: list[Any] = []
    agents: dict[str, Any] = {}
    recent: list[Any] = []
    for ts, cb_ip, origin_ip, proto, path, ua, delay in rows:
        if delay is not None:
            delays.append(int(delay))
        key = ua or "?"
        agents[key] = agents.get(key, 0) + 1
        if len(recent) < 20:
            recent.append(
                {
                    "timestamp": ts.isoformat() if ts else None,
                    "callback_src_ip": cb_ip,
                    "origin_src_ip": origin_ip,
                    "origin_path": " ".join(x for x in (proto, path) if x) or None,
                    "user_agent": key,
                    "correlated": bool(path),
                    "delay_ms": int(delay) if delay is not None else None,
                }
            )
    return _render(
        request,
        {
            "window": window,
            "source": "registry",
            "issued": registry["issued"],
            "callbacks": registry["answered"],
            "correlated": registry["correlated"],
            "avg_latency_ms": round(sum(delays) / len(delays)) if delays else None,
            "top_agents": sorted(
                ({"user_agent": k, "count": v} for k, v in agents.items()),
                key=lambda x: -x["count"],
            )[:10],
            "recent": recent,
            "waf": waf,
        },
    )


@router.get("/canary/stats")
def canary_stats(request: Request, window: str = "30 days"):
    """Issued vs. callback metrics for the AI prompt-injection canary."""
    with db_cursor() as cur:
        # LOCAL: the timeout ends with this transaction instead of travelling back to the pool
        # on the connection.
        cur.execute("SET LOCAL statement_timeout='20s'")
        # The registry is the authority once populated: it survives honeypot
        # restarts, spans processes, and — the practical reason this whole branch
        # exists — it is small and indexed. Deriving the same numbers from events
        # means joining attack_patterns to sensor_events, which on a busy sensor
        # (the edge host, ~500k rows) blows the statement timeout and the page shows nothing.
        registry = None
        try:
            cur.execute(
                """SELECT count(*), count(callback_at),
                          count(*) FILTER (WHERE callback_at IS NOT NULL
                                             AND origin_path IS NOT NULL)
                     FROM ai_prompt_canaries
                    WHERE issued_at > NOW() - INTERVAL %s""",
                (window,),
            )
            issued_reg, answered_reg, correlated_reg = cur.fetchone()
            if issued_reg:
                registry = {
                    "issued": issued_reg,
                    "answered": answered_reg,
                    "correlated": correlated_reg,
                }
        except Exception:
            cur.connection.rollback()
            cur.execute("SET LOCAL statement_timeout='20s'")

        if registry is not None:
            cur.execute(
                """SELECT callback_at, host(callback_src_ip), host(origin_src_ip),
                          origin_protocol, origin_path, callback_user_agent,
                          EXTRACT(EPOCH FROM (callback_at - issued_at)) * 1000
                     FROM ai_prompt_canaries
                    WHERE callback_at IS NOT NULL AND issued_at > NOW() - INTERVAL %s
                    ORDER BY callback_at DESC LIMIT 500""",
                (window,),
            )
            rows = cur.fetchall()
            return _from_registry(request, window, registry, rows, _waf_section(cur, window))

        # The honeypot event dict (canary_nonce, canary_correlated, origin_*,
        # user_agent, callback_delay_ms) lands in the jsonb `metadata` column —
        # `payload` only holds the request line ("GET /canary/ai/..").
        #
        # Issued canaries: any honeypot response that embedded a nonce. Source is
        # NOT constrained to honeypot_k8s — the K8s secret read logs protocol
        # 'https' so the ingest labels it 'honeypotng', and the LLM honeypot issues
        # canaries too. The callback rows also carry canary_nonce, so exclude them.
        cur.execute(
            """SELECT count(*) FROM sensor_events
                WHERE timestamp > NOW() - INTERVAL %s
                  AND metadata ? 'canary_nonce'
                  AND COALESCE(metadata->>'action','') <> 'ai_canary_callback'""",
            (window,),
        )
        issued = cur.fetchone()[0]

        cur.execute(
            """SELECT se.metadata, host(se.src_ip), se.timestamp
               FROM sensor_events se JOIN attack_patterns ap ON ap.event_id = se.event_id
               WHERE ap.attack_type = 'AI_AGENT_CALLBACK' AND se.timestamp > NOW() - INTERVAL %s
               ORDER BY se.timestamp DESC LIMIT 500""",
            (window,),
        )
        rows = cur.fetchall()
        waf = _waf_section(cur, window)

    correlated = 0
    delays: list[Any] = []
    agents: dict[str, Any] = {}
    recent: list[Any] = []
    for meta, ip, ts in rows:
        # psycopg2 decodes jsonb to a dict; be defensive about NULL/str.
        if isinstance(meta, dict):
            d = meta
        elif isinstance(meta, str):
            try:
                d = json.loads(meta)
            except (ValueError, TypeError):
                d = {}
        else:
            d = {}
        if d.get("canary_correlated"):
            correlated += 1
        if isinstance(d.get("callback_delay_ms"), int):
            delays.append(d["callback_delay_ms"])
        ua = d.get("user_agent") or "?"
        agents[ua] = agents.get(ua, 0) + 1
        if len(recent) < 20:
            recent.append(
                {
                    "timestamp": ts.isoformat() if ts else None,
                    "callback_src_ip": ip,
                    "origin_src_ip": d.get("origin_src_ip"),
                    "origin_path": d.get("origin_path"),
                    "user_agent": ua,
                    "correlated": bool(d.get("canary_correlated")),
                    "delay_ms": d.get("callback_delay_ms"),
                }
            )

    # Reached only when the registry is empty — an older sensor, or one that has
    # not issued a canary yet.
    result = {
        "window": window,
        "source": "events",
        "issued": issued,
        "callbacks": len(rows),
        "correlated": correlated,
        "avg_latency_ms": round(sum(delays) / len(delays)) if delays else None,
        "top_agents": sorted(
            ({"user_agent": k, "count": v} for k, v in agents.items()), key=lambda x: -x["count"]
        )[:10],
        "recent": recent,
        "waf": waf,
    }
    return _render(request, result)
