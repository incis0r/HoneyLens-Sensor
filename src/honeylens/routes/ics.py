"""
routes/ics.py — ICS/OT Detection Routes
=========================================
Extracted from api.py (Phase 1 refactor).
"""

from __future__ import annotations

import html
import logging
from typing import Any

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import HTMLResponse
from pydantic import BaseModel

from honeylens.database import db_cursor

# get_country_code is the GeoIP fallback used by /ics/event/{id}. Soft-import
# matches the pattern in api.py / routes/core.py / routes/classifier.py /
# routes/intelligence.py — without it, the bare reference at line 410 raises
# NameError on every ICS event detail page.
from honeylens.geoip import get_country_code
from honeylens.honeypots.body_capture import redact_structure
from honeylens.ics import ICS_HEX_KEYS, MASKERS, decode_hex, mask_hex
from honeylens.routes._helpers import (
    error_text,
    html_response,
    strip_cidr,
    valid_event_id,
    wants_html,
)

logger = logging.getLogger("api")

# Summary counters; {fp_pred} is a constant fragment from code (false_positive gate).
_SUMMARY_SQL = """
    SELECT
        COUNT(*) FILTER (WHERE TRUE{fp_pred})                          AS total,
        COUNT(*) FILTER (WHERE timestamp >= NOW()-INTERVAL '24 hours'{fp_pred}) AS last_24h,
        COUNT(*) FILTER (WHERE timestamp >= NOW()-INTERVAL '1 hour'{fp_pred})   AS last_1h,
        COUNT(*) FILTER (WHERE semantics IN ('write','command','control'){fp_pred}) AS writes_controls,
        COUNT(*) FILTER (WHERE severity = 'CRITICAL'{fp_pred})          AS critical,
        COUNT(*) FILTER (WHERE severity = 'HIGH'{fp_pred})              AS high,
        COUNT(*) FILTER (WHERE severity = 'MEDIUM'{fp_pred})            AS medium,
        COUNT(*) FILTER (WHERE severity = 'LOW'{fp_pred})               AS low,
        COUNT(*) FILTER (WHERE acknowledged = FALSE{fp_pred})           AS unacked,
        COUNT(DISTINCT src_ip) FILTER (WHERE TRUE{fp_pred})             AS unique_src,
        COUNT(DISTINCT dst_ip) FILTER (WHERE TRUE{fp_pred})             AS unique_dst,
        COUNT(*) FILTER (WHERE false_positive)                          AS false_positives
    FROM ics_events
"""

router = APIRouter(tags=["ICS/OT Detection"])


# WebUI imports (lazy)
def _ics_not_configured_html():
    from honeylens.webui.dashboard_ics import _ics_not_configured_html as fn

    return fn()


def _ics_dashboard_html(data):
    from honeylens.webui.dashboard_ics import _ics_dashboard_html as fn

    return fn(data)


# Routes — ICS/OT Detection (MITRE ATT&CK for ICS)
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# Decoded frame
# ---------------------------------------------------------------------------

# What a client is shown of a stored frame. A 64 KB capture is not rendered into a page.
HEX_CAP_BYTES = 4096


def _count(value: Any) -> int:
    """A count stored with an event, read as text; 0 for anything that is not one."""
    try:
        return max(0, int(value))
    except (TypeError, ValueError):
        return 0


def _pkt_type(meta: dict) -> int | None:
    """The row's own wire-derived packet type, for mask_hex's hint; None when absent."""
    value = meta.get("pkt_type")
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _mask_hex_keys(protocol: str | None, meta: Any) -> Any:
    """``meta`` with EVERY ``*_hex`` value masked for ``protocol`` and capped for the wire.

    The keys are found by walking the dict, not by naming them: the MQTT decoy keeps
    credentials under both ``payload_hex`` and ``frame_hex``, and a later decoy change may
    add a third. ``redact_structure`` is keyed on names and cannot see inside hex. Under a
    ``*_hex`` key every string leaf is masked, however deeply a list or dict nests it. A
    non-string scalar there is kept for a protocol with no masker, and for a hooked protocol
    replaced by "" (it cannot be shown to hold no credential). The cap is applied after the
    mask, never before it.
    """
    proto = (protocol or "").lower()
    hint = _pkt_type(meta) if isinstance(meta, dict) else None
    hooked = proto in MASKERS

    def leaf(x: Any) -> Any:
        if isinstance(x, dict):
            out: dict[Any, Any] = {}
            for k, v in x.items():
                mk = leaf(k) if isinstance(k, str) else k
                while mk in out:  # masking can collapse distinct keys; never drop a value
                    mk = f"{mk}~"
                out[mk] = leaf(v)
            return out
        if isinstance(x, list):
            return [leaf(v) for v in x]
        if isinstance(x, str):
            return mask_hex(proto, x, pkt_type=hint)[: 2 * HEX_CAP_BYTES]
        return "" if hooked and x is not None else x

    def walk(v: Any) -> Any:
        if isinstance(v, dict):
            return {
                k: leaf(x) if isinstance(k, str) and k.strip().lower().endswith("_hex") else walk(x)
                for k, x in v.items()
            }
        if isinstance(v, list):
            return [walk(x) for x in v]
        return v

    return walk(meta)


def servable_metadata(protocol: str | None, meta: Any) -> Any:
    """The only way an ICS row's dict leaves this module: hex masked, then keys redacted."""
    return redact_structure(_mask_hex_keys(protocol, meta))


def _decoded_block(protocol: str | None, meta: Any) -> dict[str, Any]:
    """The frame decoded for the screen: fields with byte offsets, a sentence, the hex.

    Reads the same key the ingest classified (``ICS_HEX_KEYS``, same order), masks it, and
    decodes the MASKED bytes, so a credential reaches neither the hex nor a field value.
    ``code`` is the decoder's own reading; the row's ``function_code`` column comes from the
    decoy itself, and the two can legitimately differ.
    """
    proto = (protocol or "").lower()
    meta = meta if isinstance(meta, dict) else {}
    key = next((k for k in ICS_HEX_KEYS if isinstance(meta.get(k), str) and meta[k]), None)
    if key is None:
        frame = None
        masked = ""
    else:
        masked = mask_hex(proto, meta[key], pkt_type=_pkt_type(meta))
        frame = decode_hex(proto, masked)
    if frame is None:
        return {
            "protocol": proto,
            "semantics": None,
            "code": None,
            "sentence": None,
            "fields": [],
            "tail": {
                "offset": 0,
                "reason": "no frame bytes were stored for this event (recorded before "
                "the decoy kept the frame)",
            },
            "hex": "",
            "hex_key": None,
            "hex_truncated": False,
            "capture_truncated": False,
            "raw_len": 0,
        }
    tail = None
    if frame.tail_offset is not None:
        tail = {"offset": frame.tail_offset, "reason": frame.tail_reason or ""}
    return {
        "protocol": frame.protocol,
        "semantics": frame.semantics,
        "code": frame.code,
        "sentence": frame.sentence,
        "fields": [
            {
                "name": f.name,
                "label": f.label,
                "offset": f.offset,
                "length": f.length,
                "value": f.value,
                "meaning": f.meaning,
            }
            for f in frame.fields
        ],
        "tail": tail,
        "hex": masked[: 2 * HEX_CAP_BYTES],
        "hex_key": key,
        "hex_truncated": len(masked) > 2 * HEX_CAP_BYTES or frame.truncated,
        "capture_truncated": frame.truncated,
        "raw_len": frame.raw_len,
    }


def _ics_table_exists() -> bool:
    """Check if ics_events table exists."""
    try:
        with db_cursor() as cur:
            cur.execute("""
                SELECT EXISTS (
                    SELECT FROM information_schema.tables
                    WHERE table_name = 'ics_events'
                )
            """)
            exists = cur.fetchone()[0]
        return exists
    except Exception:
        return False  # silent: table existence check


def _derive_intent(semantics) -> str:
    """Operator intent funnel bucket, from what the decoder saw in the bytes.

    NULL semantics (every row written before the column existed) means "we do not
    know" and is its own bucket, "unknown", never "enumeration". anomaly (function
    code outside the specification) is a positive finding and is a different
    bucket from NULL. Mirrored by _INTENT_CASE."""
    # control folds into command: the funnel is a coarse escalation rollup, both
    # mean "an order was issued to the device"; the event drawer shows the exact
    # semantics value.
    if semantics in ("command", "control"):
        return "command"
    if semantics == "write":
        return "write"
    if semantics in ("read", "discovery"):
        return "recon"
    if semantics == "enumerate":
        return "enumeration"
    if semantics == "anomaly":
        return "anomaly"
    return "unknown"


# ── Triage request body models ──────────────────────────────────────────────
class _EventIdsBody(BaseModel):
    event_ids: list[str]


class _FalsePositiveBody(BaseModel):
    event_ids: list[str] = []
    src_ip: str | None = None
    protocol: str | None = None
    dst_port: int | None = None
    note: str | None = None


class _TrustSourceBody(BaseModel):
    src_ip: str
    protocol: str | None = None


# SQL CASE that mirrors _derive_intent() exactly, for server-side intent
# filtering (the dashboard's KPI / funnel / chip drill-downs need to query the
# whole table, not just the last 500 rows the page embeds).
_INTENT_CASE = (
    "CASE"
    " WHEN semantics IN ('command','control') THEN 'command'"
    " WHEN semantics IN ('write') THEN 'write'"
    " WHEN semantics IN ('read','discovery') THEN 'recon'"
    " WHEN semantics IN ('enumerate') THEN 'enumeration'"
    " WHEN semantics IN ('anomaly') THEN 'anomaly'"
    " ELSE 'unknown' END"
)


@router.get("/ics/events")
def ics_events(
    request: Request,
    limit: int = 50,
    page: int = 1,
    ip: str | None = None,
    protocol: str | None = None,
    severity: str | None = None,
    mitre_technique: str | None = None,
    is_write: bool | None = None,
    rule: str | None = None,
    q: str | None = None,
    intent: str | None = None,
    impact: bool | None = None,
    include_fp: bool = False,
):
    """Get recent ICS/OT security events with search and pagination.

    `intent` filters on the funnel bucket (command/write/recon/enumeration/anomaly/unknown);
    `impact` = True restricts to physical-impact ops (semantics write, command or control).
    """
    if not _ics_table_exists():
        return {"error": "ICS detection not configured", "events": []}

    limit = min(max(limit, 1), 500)
    page = max(page, 1)
    offset = (page - 1) * limit

    with db_cursor() as cur:
        query = """
            SELECT event_id, timestamp, protocol, function_code, function_name,
                   src_ip::text, src_port, dst_ip::text, dst_port,
                   unit_id, register_start, register_count,
                   is_read, is_write, is_control, is_discovery,
                   mitre_tactic, mitre_technique, attack_type, rule_name,
                   severity, confidence, metadata, acknowledged, semantics
            FROM ics_events
            WHERE 1=1
        """
        params: list[Any] = []

        if not include_fp:
            query += " AND NOT false_positive"
        if ip:
            query += " AND src_ip::text LIKE %s"
            params.append(f"%{ip}%")
        if protocol:
            query += " AND protocol = %s"
            params.append(protocol)
        if severity:
            query += " AND severity = %s"
            params.append(severity.upper())
        if mitre_technique:
            query += " AND mitre_technique = %s"
            params.append(mitre_technique.upper())
        if is_write is not None:
            query += " AND is_write = %s"
            params.append(is_write)
        if impact:
            query += " AND semantics IN ('write','command','control')"
        if intent:
            query += " AND " + _INTENT_CASE + " = %s"
            params.append(intent.lower())
        if rule:
            query += " AND (rule_name ILIKE %s OR attack_type ILIKE %s)"
            params.extend([f"%{rule}%", f"%{rule}%"])
        if q:
            query += " AND (rule_name ILIKE %s OR attack_type ILIKE %s OR src_ip::text LIKE %s OR protocol ILIKE %s)"
            params.extend([f"%{q}%", f"%{q}%", f"%{q}%", f"%{q}%"])

        query += " ORDER BY timestamp DESC LIMIT %s OFFSET %s"
        params.extend([limit, offset])

        cur.execute(query, params)
        rows = cur.fetchall()

    events = [
        {
            "event_id": r[0],
            "timestamp": r[1].isoformat() if r[1] else None,
            "protocol": r[2],
            "function_code": r[3],
            "function_name": r[4],
            "src_ip": r[5],
            "src_port": r[6],
            "dst_ip": r[7],
            "dst_port": r[8],
            "unit_id": r[9],
            "register_start": r[10],
            "register_count": r[11],
            "is_read": r[12],
            "is_write": r[13],
            "is_control": r[14],
            "is_discovery": r[15],
            "mitre_tactic": r[16],
            "mitre_technique": r[17],
            "attack_type": r[18],
            "rule_name": r[19],
            "severity": r[20],
            "confidence": r[21],
            "metadata": servable_metadata(r[2], r[22]),
            "acknowledged": r[23],
            "semantics": r[24],
            "intent": _derive_intent(r[24]),
        }
        for r in rows
    ]

    if wants_html(request):
        return html_response("ICS/OT Events", events, request, "events")
    return {"events": events, "count": len(events)}


@router.get("/ics/ip/{ip}")
def ics_ip_profile(ip: str, request: Request, include_fp: bool = False):
    """Everything we know about one source IP — answers 'who was it?' and
    'are there related events with this IP?'. Aggregates + the IP's own events."""
    if not _ics_table_exists():
        return {"error": "ICS detection not configured"}
    ipc = strip_cidr(ip)
    with db_cursor() as cur:
        fp = "" if include_fp else " AND NOT false_positive"
        W = "WHERE src_ip = %s::inet" + fp

        def q(sql, one=False):
            cur.execute(sql, (ipc,))
            return cur.fetchone() if one else cur.fetchall()

        # headline counters
        s = q(
            f"""SELECT COUNT(*), MIN(timestamp), MAX(timestamp),
                     COUNT(*) FILTER (WHERE timestamp >= NOW()-INTERVAL '24 hours'),
                     COUNT(*) FILTER (WHERE timestamp >= NOW()-INTERVAL '1 hour'),
                     COUNT(*) FILTER (WHERE semantics IN ('write','command','control')),
                     COUNT(*) FILTER (WHERE severity='CRITICAL'),
                     COUNT(DISTINCT dst_ip), COUNT(DISTINCT protocol)
                  FROM ics_events {W}""",  # noqa: S608 # nosec B608 — assembled from constants in code, values passed as parameters
            one=True,
        )
        profile = dict(
            ip=ipc,
            total=s[0],
            first_seen=s[1].isoformat() if s[1] else None,
            last_seen=s[2].isoformat() if s[2] else None,
            last_24h=s[3],
            last_1h=s[4],
            writes_controls=s[5],
            critical=s[6],
            unique_targets=s[7],
            unique_protocols=s[8],
        )

        profile["intent"] = {
            r[0]: r[1]
            for r in q(f"SELECT {_INTENT_CASE} AS i, COUNT(*) FROM ics_events {W} GROUP BY i")  # noqa: S608 # nosec B608 — assembled from constants in code, values passed as parameters
        }
        profile["severity"] = {
            r[0]: r[1]
            for r in q(f"SELECT severity, COUNT(*) FROM ics_events {W} GROUP BY severity")  # noqa: S608 # nosec B608 — assembled from constants in code, values passed as parameters
        }
        profile["protocols"] = [
            dict(protocol=r[0], count=r[1])
            for r in q(
                f"SELECT protocol, COUNT(*) FROM ics_events {W} GROUP BY protocol ORDER BY 2 DESC"  # noqa: S608 # nosec B608 — assembled from constants in code, values passed as parameters
            )
        ]
        profile["targets"] = [
            dict(dst_ip=r[0], dst_port=r[1], count=r[2])
            for r in q(
                f"SELECT dst_ip::text, dst_port, COUNT(*) FROM ics_events {W} GROUP BY 1,2 ORDER BY 3 DESC LIMIT 25"  # noqa: S608 # nosec B608 — assembled from constants in code, values passed as parameters
            )
        ]
        profile["functions"] = [
            dict(protocol=r[0], function_name=r[1], count=r[2], max_severity=r[3])
            for r in q(
                f"SELECT protocol, function_name, COUNT(*), MAX(severity) FROM ics_events {W} GROUP BY 1,2 ORDER BY 3 DESC LIMIT 25"  # noqa: S608 # nosec B608 — assembled from constants in code, values passed as parameters
            )
        ]
        profile["timeline"] = [
            dict(day=str(r[0]), count=r[1])
            for r in q(
                f"SELECT timestamp::date, COUNT(*) FROM ics_events {W} AND timestamp >= NOW()-INTERVAL '30 days' GROUP BY 1 ORDER BY 1"  # noqa: S608 # nosec B608 — assembled from constants in code, values passed as parameters
            )
        ]

        # trusted? (best effort)
        try:
            t = q("SELECT bool_or(is_trusted) FROM ics_baselines WHERE src_ip = %s", one=True)
            profile["is_trusted"] = bool(t and t[0])
        except Exception:
            profile["is_trusted"] = False

        # the IP's own events (most recent)
        cur.execute(
            f"""SELECT event_id, timestamp, protocol, function_code, function_name,
                      src_ip::text, src_port, dst_ip::text, dst_port,
                      is_write, is_control, is_discovery,
                      mitre_technique, attack_type, rule_name, severity, acknowledged, semantics
                   FROM ics_events {W} ORDER BY timestamp DESC LIMIT 200""",  # noqa: S608 # nosec B608 — assembled from constants in code, values passed as parameters
            (ipc,),
        )
        profile["events"] = [
            dict(
                event_id=r[0],
                timestamp=r[1].isoformat() if r[1] else None,
                protocol=r[2],
                function_code=r[3],
                function_name=r[4],
                src_ip=r[5],
                src_port=r[6],
                dst_ip=r[7],
                dst_port=r[8],
                is_write=r[9],
                is_control=r[10],
                is_discovery=r[11],
                mitre_technique=r[12],
                attack_type=r[13],
                rule_name=r[14],
                severity=r[15],
                acknowledged=r[16],
                intent=_derive_intent(r[17]),
            )
            for r in cur.fetchall()
        ]
    return profile


@router.get("/ics/stats")
def ics_stats(request: Request, include_fp: bool = False):
    """ICS/OT CERT Dashboard — full event table + statistics.

    When include_fp is False (default) every aggregate/list query hides rows
    flagged false_positive (operator-cleared noise, e.g. the Ollama FP pattern).
    """
    if not _ics_table_exists():
        if wants_html(request):
            return HTMLResponse(content=_ics_not_configured_html())
        return {"error": "ICS detection not configured"}

    # FP gate fragments — appended to WHERE clauses unless include_fp=True.
    fp_where = "" if include_fp else " WHERE NOT false_positive"
    fp_and = "" if include_fp else " AND NOT false_positive"

    with db_cursor() as cur:
        # ── Summary counters ────────────────────────────────────────────────────
        # false_positives is the TRUE count over the whole table (ignores fp gate);
        # everything else respects the gate.
        cur.execute(_SUMMARY_SQL.format(fp_pred="" if include_fp else " AND NOT false_positive"))
        s = cur.fetchone()
        summary = dict(
            total=s[0],
            last_24h=s[1],
            last_1h=s[2],
            writes_controls=s[3],
            critical=s[4],
            high=s[5],
            medium=s[6],
            low=s[7],
            unacked=s[8],
            unique_src=s[9],
            unique_dst=s[10],
            false_positives=s[11],
        )

        # ── New sources in last 24h (first-ever event within 24h) ───────────────
        cur.execute("""
            SELECT COUNT(*) FROM (
                SELECT src_ip FROM ics_events
                GROUP BY src_ip HAVING MIN(timestamp) >= NOW()-INTERVAL '24 hours'
            ) t
        """)
        summary["new_src_24h"] = cur.fetchone()[0]

        # ── Intent funnel (full table, respects fp gate) ────────────────────────
        cur.execute(f"""
            SELECT semantics, COUNT(*)
            FROM ics_events{fp_where}
            GROUP BY 1
        """)  # noqa: S608 # nosec B608 — assembled from constants in code, values passed as parameters
        funnel = {
            "command": 0,
            "write": 0,
            "recon": 0,
            "enumeration": 0,
            "anomaly": 0,
            "unknown": 0,
        }
        for r in cur.fetchall():
            funnel[_derive_intent(r[0])] += r[1]
        summary["intent_command"] = funnel["command"]
        summary["intent_write"] = funnel["write"]
        summary["intent_recon"] = funnel["recon"]
        summary["intent_enumeration"] = funnel["enumeration"]
        summary["intent_anomaly"] = funnel["anomaly"]
        summary["intent_unknown"] = funnel["unknown"]

        # ── Cutover: how many rows in the table predate the Phase 1 write path ──
        # Compared in UTC in SQL (see _CUTOVER_SQL): sensors disagree on their session zone.
        from honeylens.webui.dashboard_ics import _CUTOVER, _CUTOVER_SQL

        cur.execute(
            _CUTOVER_SQL.format(fp_and=fp_and),
            {"cut": _CUTOVER},
        )  # nosec B608 — fp_and is a constant fragment; values are parameters
        cut = cur.fetchone()
        cutover = {
            "before": int(cut[0] or 0),
            "after": int(cut[1] or 0),
        }

        # ── By protocol ─────────────────────────────────────────────────────────
        cur.execute(f"""
            SELECT protocol,
                   COUNT(*)                                                     AS total,
                   COUNT(*) FILTER (WHERE semantics = 'write')                     AS writes,
                   COUNT(*) FILTER (WHERE semantics IN ('command','control'))   AS controls,
                   COUNT(*) FILTER (WHERE semantics IN ('discovery','enumerate')) AS discovery,
                   COUNT(*) FILTER (WHERE severity IN ('CRITICAL','HIGH'))     AS high_sev,
                   MAX(timestamp)                                               AS last_seen
            FROM ics_events{fp_where}
            GROUP BY protocol ORDER BY total DESC
        """)  # noqa: S608 # nosec B608 — assembled from constants in code, values passed as parameters
        by_protocol = [
            dict(
                protocol=r[0],
                total=r[1],
                writes=r[2],
                controls=r[3],
                discovery=r[4],
                high_sev=r[5],
                last_seen=r[6].isoformat() if r[6] else None,
            )
            for r in cur.fetchall()
        ]

        # ── By MITRE technique ──────────────────────────────────────────────────
        cur.execute(f"""
            SELECT mitre_technique, mitre_tactic, COUNT(*),
                   COUNT(*) FILTER (WHERE severity IN ('CRITICAL','HIGH')),
                   MAX(timestamp)
            FROM ics_events
            WHERE mitre_technique IS NOT NULL{fp_and}
            GROUP BY mitre_technique, mitre_tactic
            ORDER BY COUNT(*) DESC LIMIT 20
        """)  # noqa: S608 # nosec B608 — assembled from constants in code, values passed as parameters
        by_technique = [
            dict(
                technique=r[0],
                tactic=r[1],
                count=r[2],
                high_sev=r[3],
                last_seen=r[4].isoformat() if r[4] else None,
            )
            for r in cur.fetchall()
        ]

        # ── Top source IPs ───────────────────────────────────────────────────────
        cur.execute(f"""
            SELECT src_ip::text, COUNT(*),
                   COUNT(*) FILTER (WHERE semantics IN ('write','command','control')),
                   COUNT(*) FILTER (WHERE severity = 'CRITICAL'),
                   array_agg(DISTINCT protocol) FILTER (WHERE protocol IS NOT NULL)
            FROM ics_events WHERE src_ip IS NOT NULL{fp_and}
            GROUP BY src_ip ORDER BY COUNT(*) DESC LIMIT 10
        """)  # noqa: S608 # nosec B608 — assembled from constants in code, values passed as parameters
        top_src = [
            dict(ip=r[0], total=r[1], writes_controls=r[2], critical=r[3], protocols=r[4] or [])
            for r in cur.fetchall()
        ]

        # ── Top targeted devices ────────────────────────────────────────────────
        cur.execute(f"""
            SELECT dst_ip::text, dst_port, COUNT(*),
                   array_agg(DISTINCT protocol) FILTER (WHERE protocol IS NOT NULL),
                   COUNT(*) FILTER (WHERE semantics IN ('write','command','control'))
            FROM ics_events WHERE dst_ip IS NOT NULL{fp_and}
            GROUP BY dst_ip, dst_port ORDER BY COUNT(*) DESC LIMIT 10
        """)  # noqa: S608 # nosec B608 — assembled from constants in code, values passed as parameters
        top_dst = [
            dict(ip=r[0], port=r[1], total=r[2], protocols=r[3] or [], writes=r[4])
            for r in cur.fetchall()
        ]

        # ── Recent events (full detail, last 500) ───────────────────────────────
        cur.execute(f"""
            SELECT event_id, timestamp, protocol, function_code, function_name,
                   src_ip::text, src_port, dst_ip::text, dst_port,
                   unit_id, device_address, register_start, register_count, data_value,
                   is_read, is_write, is_control, is_discovery, is_anomaly,
                   mitre_tactic, mitre_technique, attack_type, rule_name,
                   severity, confidence, source, acknowledged, false_positive, notes,
                   metadata, semantics
            FROM ics_events{fp_where}
            ORDER BY timestamp DESC LIMIT 500
        """)  # noqa: S608 # nosec B608 — assembled from constants in code, values passed as parameters
        cols = [
            "event_id",
            "timestamp",
            "protocol",
            "function_code",
            "function_name",
            "src_ip",
            "src_port",
            "dst_ip",
            "dst_port",
            "unit_id",
            "device_address",
            "register_start",
            "register_count",
            "data_value",
            "is_read",
            "is_write",
            "is_control",
            "is_discovery",
            "is_anomaly",
            "mitre_tactic",
            "mitre_technique",
            "attack_type",
            "rule_name",
            "severity",
            "confidence",
            "source",
            "acknowledged",
            "false_positive",
            "notes",
            "metadata",
            "semantics",
        ]
        events = []
        for r in cur.fetchall():
            row = dict(zip(cols, r, strict=False))
            row["timestamp"] = row["timestamp"].isoformat() if row["timestamp"] else None
            row["metadata"] = servable_metadata(row["protocol"], row["metadata"])
            row["intent"] = _derive_intent(row["semantics"])
            events.append(row)

        # ── Function code breakdown (Modbus + S7comm) ────────────────────────────
        cur.execute(f"""
            SELECT protocol, function_code, function_name,
                   COUNT(*) as total,
                   COUNT(*) FILTER (WHERE semantics = 'write') as writes,
                   COUNT(*) FILTER (WHERE semantics IN ('command','control')) as controls,
                   COUNT(*) FILTER (WHERE semantics = 'read') as reads,
                   COUNT(*) FILTER (WHERE semantics IN ('discovery','enumerate')) as discovery,
                   COUNT(DISTINCT src_ip) as unique_src,
                   MAX(severity) as max_severity
            FROM ics_events
            WHERE function_code IS NOT NULL{fp_and}
            GROUP BY protocol, function_code, function_name
            ORDER BY protocol, total DESC
        """)  # noqa: S608 # nosec B608 — assembled from constants in code, values passed as parameters
        by_function = [
            dict(
                protocol=r[0],
                function_code=r[1],
                function_name=r[2],
                total=r[3],
                writes=r[4],
                controls=r[5],
                reads=r[6],
                discovery=r[7],
                unique_src=r[8],
                max_severity=r[9],
            )
            for r in cur.fetchall()
        ]

        # ── Write/Control operations (CRITICAL — safety-relevant) ──────────────
        cur.execute(f"""
            SELECT event_id, timestamp, protocol, function_code, function_name,
                   src_ip::text, dst_ip::text, dst_port,
                   unit_id, register_start, register_count, data_value,
                   severity, mitre_technique, attack_type
            FROM ics_events
            WHERE (semantics IN ('write','command','control')){fp_and}
            ORDER BY timestamp DESC LIMIT 50
        """)  # noqa: S608 # nosec B608 — assembled from constants in code, values passed as parameters
        write_ops = [
            dict(
                event_id=r[0],
                timestamp=r[1].isoformat() if r[1] else None,
                protocol=r[2],
                function_code=r[3],
                function_name=r[4],
                src_ip=r[5],
                dst_ip=r[6],
                dst_port=r[7],
                unit_id=r[8],
                register_start=r[9],
                register_count=r[10],
                data_value=r[11],
                severity=r[12],
                mitre_technique=r[13],
                attack_type=r[14],
            )
            for r in cur.fetchall()
        ]

        # ── Daily ICS event trend ──────────────────────────────────────────────
        cur.execute(f"""
            SELECT timestamp::date as day,
                   COUNT(*) as total,
                   COUNT(*) FILTER (WHERE semantics IN ('write','command','control')) as write_ctrl,
                   COUNT(*) FILTER (WHERE semantics IN ('discovery','enumerate')) as discovery,
                   COUNT(*) FILTER (WHERE severity IN ('CRITICAL','HIGH')) as high_sev
            FROM ics_events
            WHERE timestamp >= NOW() - INTERVAL '30 days'{fp_and}
            GROUP BY day ORDER BY day DESC
        """)  # noqa: S608 # nosec B608 — assembled from constants in code, values passed as parameters
        daily_trend = [
            dict(day=str(r[0]), total=r[1], write_ctrl=r[2], discovery=r[3], high_sev=r[4])
            for r in cur.fetchall()
        ]

        # ── Needs-attention queue (server-built triage list) ────────────────────
        # Newest unacked, non-FP, write/control or CRITICAL/HIGH events.
        cur.execute("""
            SELECT event_id, timestamp, protocol, function_name,
                   attack_type, is_control, is_write, is_discovery, severity,
                   src_ip::text, dst_ip::text, dst_port, mitre_technique, semantics
            FROM ics_events
            WHERE (semantics IN ('write','command','control') OR severity IN ('CRITICAL','HIGH'))
              AND acknowledged = FALSE
              AND NOT false_positive
            ORDER BY timestamp DESC LIMIT 100
        """)
        needs_attention = []
        for r in cur.fetchall():
            needs_attention.append(
                dict(
                    event_id=r[0],
                    timestamp=r[1].isoformat() if r[1] else None,
                    protocol=r[2],
                    function_name=r[3],
                    intent=_derive_intent(r[13]),
                    severity=r[8],
                    src_ip=r[9],
                    dst_ip=r[10],
                    dst_port=r[11],
                    attack_type=r[4],
                    mitre_technique=r[12],
                )
            )

    result = dict(
        summary=summary,
        by_protocol=by_protocol,
        by_technique=by_technique,
        top_src=top_src,
        top_dst=top_dst,
        events=events,
        by_function=by_function,
        write_ops=write_ops,
        daily_trend=daily_trend,
        needs_attention=needs_attention,
        cutover=cutover,
    )

    # ICS vendor advisories (Idea 32 Phase D) — non-blocking with timeout
    try:
        from honeylens.intelligence.circl_enricher import _cache

        # Only use cached data — never block page render with live API calls
        cached = _cache.get("ics:advisories", 86400)  # 24h fallback TTL
        result["advisories"] = cached.get("advisories", []) if cached else []
    except Exception as e:
        logger.debug("ICS advisories fetch failed: %s", e)
        result["advisories"] = []

    if wants_html(request):
        return HTMLResponse(content=_ics_dashboard_html(result))
    return result


@router.get("/ics/event/{event_id}")
def ics_event_detail(event_id: str, request: Request):
    """Get full detail for a single ICS/OT event."""
    if not valid_event_id(event_id):
        raise HTTPException(status_code=400, detail="Invalid event_id format")
    if not _ics_table_exists():
        raise HTTPException(status_code=503, detail="ICS detection not configured")

    with db_cursor() as cur:
        cur.execute(
            """
            SELECT
                event_id, timestamp, protocol, function_code, function_name,
                src_ip::text, src_port, dst_ip::text, dst_port,
                unit_id, device_address, register_start, register_count, data_value,
                is_read, is_write, is_control, is_discovery, is_anomaly,
                mitre_tactic, mitre_technique, mitre_subtechnique,
                attack_type, rule_name,
                severity, confidence, source,
                acknowledged, false_positive, notes,
                metadata, created_at
            FROM ics_events
            WHERE event_id = %s
        """,
            (event_id,),
        )
        row = cur.fetchone()

        # Also fetch the corresponding sensor_event for payload/JA3/scan_score
        cur.execute(
            """
            SELECT s.payload, s.payload_hash, s.scan_score, s.port_entropy, s.ja3, s.attack_types,
                   j.fingerprint AS ja4
            FROM sensor_events s
            LEFT JOIN ja4_fingerprints j ON j.event_id = s.event_id
            WHERE s.event_id = %s
        """,
            (event_id,),
        )
        sensor_row = cur.fetchone()

    if not row:
        raise HTTPException(status_code=404, detail="ICS event not found")

    cols = [
        "event_id",
        "timestamp",
        "protocol",
        "function_code",
        "function_name",
        "src_ip",
        "src_port",
        "dst_ip",
        "dst_port",
        "unit_id",
        "device_address",
        "register_start",
        "register_count",
        "data_value",
        "is_read",
        "is_write",
        "is_control",
        "is_discovery",
        "is_anomaly",
        "mitre_tactic",
        "mitre_technique",
        "mitre_subtechnique",
        "attack_type",
        "rule_name",
        "severity",
        "confidence",
        "source",
        "acknowledged",
        "false_positive",
        "notes",
        "metadata",
        "created_at",
    ]
    result = dict(zip(cols, row, strict=False))
    result["timestamp"] = result["timestamp"].isoformat() if result["timestamp"] else None
    result["decoded"] = _decoded_block(result["protocol"], result["metadata"])
    result["metadata"] = servable_metadata(result["protocol"], result["metadata"])
    result["created_at"] = result["created_at"].isoformat() if result["created_at"] else None

    # Country for src_ip
    result["country_code"] = get_country_code(result["src_ip"]) if result["src_ip"] else "??"

    if sensor_row:
        result["payload"] = sensor_row[0]
        result["payload_hash"] = sensor_row[1]
        result["scan_score"] = sensor_row[2]
        result["entropy"] = sensor_row[3]
        result["ja3"] = sensor_row[4]
        result["attack_types"] = sensor_row[5]
        result["ja4"] = sensor_row[6]

    return result


@router.get("/ics/event/{event_id}/packet")
def ics_event_packet(event_id: str, request: Request):
    """The packet view for one event, as an HTML fragment for the drawer.

    Built from the same `decoded` block `/ics/event/{id}` serves (already masked and
    redacted) and rendered server-side with every value escaped, so the page's script
    only places it. The row's own function_code goes along so the screen can show the
    decoy's reading and the decoder's side by side."""
    from honeylens.webui.dashboard_ics import _render_packet_view

    detail = ics_event_detail(event_id, request)
    return HTMLResponse(
        content=_render_packet_view(detail["decoded"], recorded_code=detail.get("function_code"))
    )


@router.get("/ics/mitre-matrix")
def ics_mitre_matrix(request: Request):
    """Get MITRE ATT&CK for ICS coverage matrix."""
    if not _ics_table_exists():
        return {"error": "ICS detection not configured"}

    with db_cursor() as cur:
        # Get all detected techniques grouped by tactic
        cur.execute("""
            SELECT mitre_tactic, mitre_technique, COUNT(*),
                   MAX(timestamp) as last_seen,
                   COUNT(*) FILTER (WHERE timestamp >= NOW() - INTERVAL '24 hours') as last_24h
            FROM ics_events
            WHERE mitre_technique IS NOT NULL
            GROUP BY mitre_tactic, mitre_technique
            ORDER BY mitre_tactic, COUNT(*) DESC
        """)

        # Build matrix structure
        matrix: dict[str, Any] = {}
        for row in cur.fetchall():
            tactic = row[0] or "unknown"
            if tactic not in matrix:
                matrix[tactic] = []
            matrix[tactic].append(
                {
                    "technique": row[1],
                    "count": row[2],
                    "last_seen": row[3].isoformat() if row[3] else None,
                    "last_24h": row[4],
                }
            )

    # Define ICS tactic order
    tactic_order = [
        "initial-access",
        "execution",
        "persistence",
        "privilege-escalation",
        "evasion",
        "discovery",
        "lateral-movement",
        "collection",
        "command-and-control",
        "inhibit-response-function",
        "impair-process-control",
        "impact",
    ]

    # Sort by tactic order
    ordered_matrix = {}
    for tactic in tactic_order:
        if tactic in matrix:
            ordered_matrix[tactic] = matrix[tactic]
    # Add any remaining tactics
    for tactic in matrix:
        if tactic not in ordered_matrix:
            ordered_matrix[tactic] = matrix[tactic]

    result = {
        "matrix": ordered_matrix,
        "total_tactics": len(ordered_matrix),
        "total_techniques": sum(len(techs) for techs in ordered_matrix.values()),
    }

    if wants_html(request):
        return html_response("MITRE ATT&CK for ICS Matrix", result, request, "stats")
    return result


@router.get("/ics/baselines")
def ics_baselines(request: Request, limit: int = 100, trusted_only: bool = False):
    """Get ICS communication baselines."""
    if not _ics_table_exists():
        return {"error": "ICS detection not configured"}

    with db_cursor() as cur:
        query = """
            SELECT protocol, src_ip::text, dst_ip::text, dst_port,
                   allowed_functions, typical_rate,
                   is_hmi, is_engineering, is_trusted,
                   first_seen, last_seen, request_count, anomaly_count
            FROM ics_baselines
        """
        if trusted_only:
            query += " WHERE is_trusted = TRUE"
        query += " ORDER BY request_count DESC LIMIT %s"

        cur.execute(query, (limit,))

        result = [
            {
                "protocol": r[0],
                "src_ip": r[1],
                "dst_ip": r[2],
                "dst_port": r[3],
                "allowed_functions": r[4],
                "typical_rate": r[5],
                "is_hmi": r[6],
                "is_engineering": r[7],
                "is_trusted": r[8],
                "first_seen": r[9].isoformat() if r[9] else None,
                "last_seen": r[10].isoformat() if r[10] else None,
                "request_count": r[11],
                "anomaly_count": r[12],
            }
            for r in cur.fetchall()
        ]

    if wants_html(request):
        return html_response("ICS Baselines", result, request, "events")
    return {"baselines": result, "count": len(result)}


@router.post("/ics/baselines/trust")
def ics_trust_baseline(
    request: Request,
    src_ip: str,
    dst_ip: str,
    protocol: str,
    is_hmi: bool = False,
    is_engineering: bool = False,
):
    """Mark an ICS communication pair as trusted. Admin only."""
    if request and not getattr(request.state, "is_admin", False):
        raise HTTPException(status_code=403, detail="Admin access required")
    if not _ics_table_exists():
        raise HTTPException(status_code=400, detail="ICS detection not configured")

    with db_cursor() as cur:
        cur.execute(
            """
            UPDATE ics_baselines
            SET is_trusted = TRUE, is_hmi = %s, is_engineering = %s
            WHERE src_ip = %s AND dst_ip = %s AND protocol = %s
            RETURNING id
        """,
            (is_hmi, is_engineering, src_ip, dst_ip, protocol),
        )

        result = cur.fetchone()
        cur.connection.commit()

    if not result:
        raise HTTPException(status_code=404, detail="Baseline not found")

    return {"status": "trusted", "id": result[0]}


@router.get("/ics/summary")
def ics_summary(request: Request):
    """Get ICS/OT detection summary for dashboard."""
    if not _ics_table_exists():
        return {"enabled": False, "message": "ICS detection not configured"}

    with db_cursor() as cur:
        # Total events
        cur.execute("SELECT COUNT(*) FROM ics_events")
        total = cur.fetchone()[0]

        # Last 24 hours
        cur.execute("""
            SELECT COUNT(*) FROM ics_events
            WHERE timestamp >= NOW() - INTERVAL '24 hours'
        """)
        last_24h = cur.fetchone()[0]

        # Critical events (writes/controls) last 24h
        cur.execute("""
            SELECT COUNT(*) FROM ics_events
            WHERE semantics IN ('write','command','control')
              AND timestamp >= NOW() - INTERVAL '24 hours'
        """)
        critical_24h = cur.fetchone()[0]

        # Protocols seen
        cur.execute("""
            SELECT protocol, COUNT(*) FROM ics_events
            GROUP BY protocol ORDER BY COUNT(*) DESC LIMIT 5
        """)
        protocols = {r[0]: r[1] for r in cur.fetchall()}

        # Most recent event
        cur.execute("""
            SELECT timestamp, protocol, mitre_technique, severity, src_ip::text
            FROM ics_events
            ORDER BY timestamp DESC
            LIMIT 1
        """)
        recent = cur.fetchone()

    result = {
        "enabled": True,
        "total_events": total,
        "last_24h": last_24h,
        "critical_24h": critical_24h,
        "protocols": protocols,
        "most_recent": {
            "timestamp": recent[0].isoformat() if recent else None,
            "protocol": recent[1] if recent else None,
            "mitre_technique": recent[2] if recent else None,
            "severity": recent[3] if recent else None,
            "src_ip": recent[4] if recent else None,
        }
        if recent
        else None,
    }

    if wants_html(request):
        return html_response("ICS/OT Summary", result, request, "stats")
    return result


@router.get("/llm/dashboard")
def llm_dashboard(request: Request):
    """LLM Honeypot Dashboard (Idea 37 Phase G)."""
    with db_cursor() as cur:
        result: dict[str, Any] = {
            "stats": {},
            "events": [],
            "sessions": [],
            "by_category": [],
            "by_actor": [],
            "honeytokens": [],
        }

        try:
            # Stats
            cur.execute("""
                SELECT COUNT(*) as total,
                       COUNT(DISTINCT src_ip) as unique_ips,
                       COUNT(DISTINCT session_id) as unique_sessions,
                       COUNT(*) FILTER (WHERE actor_type = 'LLM_AGENT') as agents,
                       COUNT(*) FILTER (WHERE response_strategy = 'deliberate_leak') as leaked,
                       COUNT(*) FILTER (WHERE severity = 'CRITICAL') as critical,
                       COUNT(*) FILTER (WHERE severity = 'HIGH') as high
                FROM llm_honeypot_events
            """)
            r = cur.fetchone()
            result["stats"] = {
                "total": r[0],
                "unique_ips": r[1],
                "unique_sessions": r[2],
                "agents_detected": r[3],
                "creds_leaked": r[4],
                "critical": r[5],
                "high": r[6],
            }

            # By category
            cur.execute("""
                SELECT attack_category, COUNT(*) as cnt
                FROM llm_honeypot_events
                GROUP BY attack_category ORDER BY cnt DESC
            """)
            result["by_category"] = [{"category": r[0], "count": r[1]} for r in cur.fetchall()]

            # By actor type
            cur.execute("""
                SELECT COALESCE(actor_type, 'UNKNOWN') as actor_type, COUNT(*) as cnt
                FROM llm_honeypot_events
                GROUP BY actor_type ORDER BY cnt DESC
            """)
            result["by_actor"] = [{"actor_type": r[0], "count": r[1]} for r in cur.fetchall()]

            # Recent events
            # The table holds the message that was answered. What the caller sent around it
            # — their system prompt, their tool definitions — is stored with the event itself, and
            # for a compute thief that is the finding while the message is `continue`. Joined
            # for the fifty rows shown, so the list can say it is there. Sizes only: the text is
            # served by the event detail, which redacts it.
            cur.execute("""
                SELECT l.timestamp::text, l.attack_category, l.severity, l.actor_type,
                       host(l.src_ip), LEFT(l.user_message, 200), l.attack_rules,
                       l.confidence, l.response_strategy, l.session_id,
                       se.metadata->'conversation_meta'->>'system_prompt_chars',
                       se.metadata->'conversation_meta'->>'tools_count',
                       se.metadata->'conversation_meta'->>'messages_count'
                FROM (SELECT * FROM llm_honeypot_events ORDER BY timestamp DESC LIMIT 50) l
                LEFT JOIN sensor_events se ON se.event_id = l.event_id
                ORDER BY l.timestamp DESC
            """)
            result["events"] = [
                {
                    "timestamp": r[0],
                    "attack_category": r[1],
                    "severity": r[2],
                    "actor_type": r[3],
                    "src_ip": r[4],
                    "user_message": r[5],
                    "attack_rules": r[6] or [],
                    "confidence": r[7],
                    "response_strategy": r[8],
                    "session_id": r[9],
                    "system_prompt_chars": _count(r[10]),
                    "tools_count": _count(r[11]),
                    "messages_count": _count(r[12]),
                }
                for r in cur.fetchall()
            ]

            # Sessions summary
            cur.execute("""
                SELECT host(src_ip) as ip,
                       COUNT(*) as turns,
                       MAX(severity) as max_severity,
                       MAX(actor_type) as actor_type,
                       STRING_AGG(DISTINCT attack_category, ', ') as categories,
                       BOOL_OR(response_strategy = 'deliberate_leak') as has_leak,
                       MIN(timestamp)::text as first_seen,
                       MAX(timestamp)::text as last_seen
                FROM llm_honeypot_events
                GROUP BY src_ip
                ORDER BY turns DESC
            """)
            result["sessions"] = [
                {
                    "src_ip": r[0],
                    "turns": r[1],
                    "max_severity": r[2],
                    "actor_type": r[3] or "UNKNOWN",
                    "top_categories": r[4],
                    "has_leak": r[5],
                    "first_seen": r[6],
                    "last_seen": r[7],
                }
                for r in cur.fetchall()
            ]

            # Honeytokens leaked
            cur.execute("""
                SELECT host(src_ip) AS ip, session_id, timestamp::text,
                       LEFT(response_text, 200) AS response_preview,
                       attack_category, user_message
                FROM llm_honeypot_events
                WHERE response_strategy = 'deliberate_leak'
                ORDER BY timestamp DESC LIMIT 50
            """)
            result["honeytokens"] = [
                {
                    "src_ip": r[0],
                    "session_id": r[1],
                    "timestamp": r[2],
                    "response_preview": r[3],
                    "attack_category": r[4],
                    "user_message": r[5],
                }
                for r in cur.fetchall()
            ]

        except Exception as exc:
            logger.warning("LLM dashboard error: %s", exc)

    if wants_html(request):
        from honeylens.webui.dashboard_llm import llm_dashboard_html

        return HTMLResponse(content=llm_dashboard_html(result))
    return result


@router.get("/llm/session/{session_key}")
def llm_session_replay(session_key: str, request: Request):
    """Replay a full LLM honeypot conversation by session_id or src_ip."""
    try:
        with db_cursor() as cur:
            # Try as session_id first, then as IP
            cur.execute(
                """
                SELECT event_id, timestamp::text, session_id, host(src_ip),
                       turn_number, user_message, response_text,
                       attack_category, attack_rules, severity, confidence,
                       actor_type, response_strategy, response_ms
                FROM llm_honeypot_events
                WHERE session_id = %s OR host(src_ip) = %s
                ORDER BY timestamp ASC
            """,
                (session_key, session_key),
            )
            cols = [
                "event_id",
                "timestamp",
                "session_id",
                "src_ip",
                "turn",
                "user_message",
                "response_text",
                "attack_category",
                "attack_rules",
                "severity",
                "confidence",
                "actor_type",
                "response_strategy",
                "response_ms",
            ]
            messages = [dict(zip(cols, r, strict=False)) for r in cur.fetchall()]
        result = {"session_key": session_key, "messages": messages, "total_turns": len(messages)}
        if wants_html(request):
            from honeylens.webui.dashboard_llm import llm_session_replay_html

            return HTMLResponse(content=llm_session_replay_html(result))
        return result
    except Exception as e:
        return {"error": error_text(e, "llm_session_replay"), "messages": []}


@router.get("/llm/live")
def llm_live_feed(request: Request, since_id: int = 0):
    """Live feed of recent LLM honeypot events (for polling).
    Returns events newer than since_id."""
    try:
        with db_cursor() as cur:
            cur.execute(
                """
                SELECT id, timestamp::text, attack_category, severity, actor_type,
                       host(src_ip), LEFT(user_message, 150), LEFT(response_text, 150),
                       response_strategy, session_id, confidence
                FROM llm_honeypot_events
                WHERE id > %s
                ORDER BY id DESC LIMIT 20
            """,
                (since_id,),
            )
            events = [
                {
                    "id": r[0],
                    "timestamp": r[1],
                    "category": r[2],
                    "severity": r[3],
                    "actor_type": r[4],
                    "src_ip": r[5],
                    "user_message": r[6],
                    "response_text": r[7],
                    "response_strategy": r[8],
                    "session_id": r[9],
                    "confidence": r[10],
                }
                for r in cur.fetchall()
            ]
        max_id = max((e["id"] for e in events), default=since_id)
        return {"events": events, "max_id": max_id, "count": len(events)}
    except Exception as e:
        return {"events": [], "max_id": since_id, "error": error_text(e, "llm_live_feed")}


@router.get("/cve/dashboard")
def cve_dashboard(request: Request):
    """CVE Intelligence Dashboard (Idea 32)."""
    with db_cursor() as cur:
        # Fetch all CVE intelligence
        cve_rows = []
        try:
            cur.execute("""
                SELECT cve_id, title, cvss_score, cvss_severity, is_kev,
                       times_seen, vendor, product,
                       first_seen_on_sensor, last_seen_on_sensor
                FROM cve_intelligence
                ORDER BY times_seen DESC, cvss_score DESC NULLS LAST
            """)
            cols = [d[0] for d in cur.description]
            for r in cur.fetchall():
                row = dict(zip(cols, r, strict=False))
                for k in ("first_seen_on_sensor", "last_seen_on_sensor"):
                    if row.get(k):
                        row[k] = row[k].isoformat()
                cve_rows.append(row)
        except Exception as e:
            logger.debug("CVE intelligence query failed: %s", e)

        # AI enrichment stats
        ai_summary = {"total_enriched": 0, "pending": 0}
        try:
            cur.execute("SELECT COUNT(*) FROM ai_analysis WHERE cve_details IS NOT NULL")
            ai_summary["total_enriched"] = cur.fetchone()[0]
            cur.execute("""
                SELECT COUNT(*) FROM ai_analysis
                WHERE claude_cve IS NOT NULL AND claude_cve != '' AND claude_cve != 'None'
                  AND cve_details IS NULL
            """)
            ai_summary["pending"] = cur.fetchone()[0]
        except Exception as e:
            logger.debug("AI enrichment stats query failed: %s", e)

        # KEV stats — cache_only on the request path so a cold cache cannot stall
        # the /cve/dashboard render (CIRCL pagination is ~3 minutes uncached).
        kev_stats = {}
        try:
            from honeylens.intelligence.circl_enricher import get_kev_list

            kev = get_kev_list(cache_only=True)
            kev_stats["total_kev"] = len(kev)
        except Exception as e:
            logger.debug("KEV list fetch failed: %s", e)
            kev_stats["total_kev"] = 0

        # CVE timeline: first_seen grouped by day (last 90 days)
        cve_timeline = []
        try:
            cur.execute("""
                SELECT first_seen_on_sensor::date AS day, COUNT(*) AS new_cves,
                       SUM(times_seen) AS total_hits
                FROM cve_intelligence
                WHERE first_seen_on_sensor >= NOW() - INTERVAL '90 days'
                GROUP BY day ORDER BY day
            """)
            cve_timeline = [
                {"day": str(r[0]), "new_cves": r[1], "total_hits": r[2]} for r in cur.fetchall()
            ]
        except Exception as e:
            logger.debug("CVE timeline query failed: %s", e)

        # CVE-to-attacker mapping: which IPs triggered which CVEs
        cve_attackers = []
        try:
            cur.execute("""
                SELECT ci.cve_id, ci.cvss_score, ci.cvss_severity, ci.is_kev,
                       host(se.src_ip) AS src_ip, COUNT(*) AS hits,
                       MAX(se.timestamp) AS last_seen
                FROM cve_intelligence ci
                JOIN attack_patterns ap ON ap.attack_type LIKE '%%' || REPLACE(ci.cve_id, '-', '_') || '%%'
                    OR ap.matched_text LIKE '%%' || ci.cve_id || '%%'
                JOIN sensor_events se ON se.event_id = ap.event_id
                GROUP BY ci.cve_id, ci.cvss_score, ci.cvss_severity, ci.is_kev, host(se.src_ip)
                ORDER BY hits DESC
                LIMIT 100
            """)
            cve_attackers = [
                {
                    "cve_id": r[0],
                    "cvss_score": r[1],
                    "cvss_severity": r[2],
                    "is_kev": r[3],
                    "src_ip": r[4],
                    "hits": r[5],
                    "last_seen": r[6].isoformat() if r[6] else None,
                }
                for r in cur.fetchall()
            ]
        except Exception as e:
            logger.debug("CVE-to-attacker mapping query failed: %s", e)

    if wants_html(request):
        from honeylens.webui.dashboard_cve import cve_dashboard_html

        return HTMLResponse(
            content=cve_dashboard_html(
                cve_rows,
                ai_summary,
                kev_stats,
                cve_timeline=cve_timeline,
                cve_attackers=cve_attackers,
            )
        )
    return {
        "cves": cve_rows,
        "ai_summary": ai_summary,
        "kev_stats": kev_stats,
        "cve_timeline": cve_timeline,
        "cve_attackers": cve_attackers,
    }


@router.get("/cve/trending")
def cve_trending(request: Request, days: int = 30, limit: int = 20):
    """Trending CVEs detected on this sensor (Idea 32 Phase E)."""
    try:
        with db_cursor() as cur:
            cur.execute(
                """
                SELECT cve_id, title, cvss_score, cvss_severity, is_kev,
                       times_seen, first_seen_on_sensor, last_seen_on_sensor
                FROM cve_intelligence
                WHERE last_seen_on_sensor >= NOW() - INTERVAL '%s days'
                ORDER BY times_seen DESC, cvss_score DESC NULLS LAST
                LIMIT %s
            """,
                (days, limit),
            )
            cols = [d[0] for d in cur.description]
            rows = [dict(zip(cols, r, strict=False)) for r in cur.fetchall()]
            for r in rows:
                for k in ("first_seen_on_sensor", "last_seen_on_sensor"):
                    if r.get(k):
                        r[k] = r[k].isoformat()
    except Exception as e:
        logger.debug("CVE trending query failed: %s", e)
        rows = []

    result = {"trending": rows, "days": days}
    if wants_html(request):
        from honeylens.webui.shared import SHARED_CSS, nav_bar_html, sortable_table_js

        esc = html.escape
        trows = ""
        for r in rows:
            sev = str(r.get("cvss_severity") or "")
            sc = {
                "CRITICAL": "#ef4444",
                "HIGH": "#f97316",
                "MEDIUM": "#eab308",
                "LOW": "#22c55e",
            }.get(sev, "#64748b")
            kev = (
                ' <span style="background:#ef4444;color:#fff;padding:1px 5px;border-radius:3px;font-size:9px;font-weight:700">KEV</span>'
                if r.get("is_kev")
                else ""
            )
            cve_id = esc(str(r.get("cve_id", "")))
            trows += (
                f"<tr>"
                f'<td><a href="https://vulnerability.circl.lu/cve/{cve_id}" target="_blank" '
                f'style="color:#f87171;text-decoration:none">{cve_id}</a>{kev}</td>'
                f'<td style="color:{sc};font-weight:700">{r.get("cvss_score") or "—"}</td>'
                f'<td style="color:{sc}">{sev}</td>'
                f'<td style="text-align:center;font-weight:700">{r.get("times_seen", 0)}</td>'
                f'<td class="trunc" title="{esc(str(r.get("title") or ""))}">{esc(str(r.get("title") or "")[:80])}</td>'
                f'<td style="color:#64748b">{str(r.get("first_seen_on_sensor") or "")[:10]}</td>'
                f'<td style="color:#64748b">{str(r.get("last_seen_on_sensor") or "")[:10]}</td>'
                f"</tr>"
            )
        if not trows:
            trows = '<tr><td colspan="7" style="text-align:center;color:#64748b;padding:30px">No CVEs tracked yet. Run AI analysis to detect CVEs.</td></tr>'
        h = f"""<!DOCTYPE html><html><head><meta charset="utf-8">
<title>Trending CVEs</title>
<style>{SHARED_CSS}</style></head><body>
{nav_bar_html("cve")}
<div class="page">
<h2 style="color:#f8fafc;margin-bottom:16px">Trending CVEs on Sensor <span style="color:#64748b;font-size:14px">(last {days} days)</span></h2>
<div style="overflow-x:auto">
<table style="width:100%;border-collapse:collapse;font-size:12px">
<thead><tr style="border-bottom:1px solid #334155;color:#64748b;font-size:10px;text-transform:uppercase">
<th style="padding:8px;text-align:left">CVE</th>
<th style="padding:8px">CVSS</th><th style="padding:8px">Severity</th>
<th style="padding:8px">Hits</th><th style="padding:8px;text-align:left">Title</th>
<th style="padding:8px">First Seen</th><th style="padding:8px">Last Seen</th>
</tr></thead><tbody>{trows}</tbody></table></div>
</div>
{sortable_table_js()}
</body></html>"""
        return HTMLResponse(content=h)
    return result


@router.get("/ics/advisories")
def ics_advisories():
    """Get ICS vendor advisories from CIRCL (Idea 32 Phase D)."""
    try:
        from honeylens.intelligence.circl_enricher import get_ics_advisories_cached

        return {"advisories": get_ics_advisories_cached()}
    except ImportError:
        return {"advisories": [], "error": "CIRCL enricher not available"}
    except Exception as e:
        return {"advisories": [], "error": error_text(e, "ics_advisories")}


# ---------------------------------------------------------------------------
# Operator triage API — ack / unack / false-positive / trust-source
# All admin-gated, all mutate ics_events. Match the file's error style.
# ---------------------------------------------------------------------------


def _require_admin(request: Request):
    if request and not getattr(request.state, "is_admin", False):
        raise HTTPException(status_code=403, detail="Admin access required")


@router.post("/ics/triage/ack")
def ics_triage_ack(body: _EventIdsBody, request: Request):
    """Acknowledge a batch of ICS events. Admin only."""
    _require_admin(request)
    if not _ics_table_exists():
        raise HTTPException(status_code=400, detail="ICS detection not configured")
    if not body.event_ids:
        raise HTTPException(status_code=400, detail="event_ids must be non-empty")

    with db_cursor() as cur:
        cur.execute(
            "UPDATE ics_events SET acknowledged = TRUE WHERE event_id = ANY(%s)", (body.event_ids,)
        )
        affected = cur.rowcount
    return {"status": "ok", "acknowledged": affected}


@router.post("/ics/triage/unack")
def ics_triage_unack(body: _EventIdsBody, request: Request):
    """Un-acknowledge (undo) a batch of ICS events. Admin only."""
    _require_admin(request)
    if not _ics_table_exists():
        raise HTTPException(status_code=400, detail="ICS detection not configured")
    if not body.event_ids:
        raise HTTPException(status_code=400, detail="event_ids must be non-empty")

    with db_cursor() as cur:
        cur.execute(
            "UPDATE ics_events SET acknowledged = FALSE WHERE event_id = ANY(%s)", (body.event_ids,)
        )
        affected = cur.rowcount
    return {"status": "ok", "unacknowledged": affected}


@router.post("/ics/triage/false-positive")
def ics_triage_false_positive(body: _FalsePositiveBody, request: Request):
    """Mark events as false-positive (also acknowledges them). Admin only.

    Two modes: explicit event_ids, or a pattern (src_ip / protocol / dst_port).
    This is how the operator clears recurring noise like the Ollama FP pattern.
    """
    _require_admin(request)
    if not _ics_table_exists():
        raise HTTPException(status_code=400, detail="ICS detection not configured")

    has_pattern = any(v is not None for v in (body.src_ip, body.protocol, body.dst_port))
    if not body.event_ids and not has_pattern:
        raise HTTPException(
            status_code=400, detail="Provide event_ids or at least one of src_ip/protocol/dst_port"
        )

    set_clause = "false_positive = TRUE, acknowledged = TRUE"
    params: list[Any] = []
    if body.note is not None:
        set_clause += ", notes = %s"
        params.append(body.note)

    if body.event_ids:
        where = "event_id = ANY(%s)"
        params.append(body.event_ids)
    else:
        conds = []
        if body.src_ip is not None:
            conds.append("src_ip = %s::inet")
            params.append(body.src_ip)
        if body.protocol is not None:
            conds.append("protocol = %s")
            params.append(body.protocol)
        if body.dst_port is not None:
            conds.append("dst_port = %s")
            params.append(body.dst_port)
        where = " AND ".join(conds)

    with db_cursor() as cur:
        cur.execute(f"UPDATE ics_events SET {set_clause} WHERE {where}", params)  # noqa: S608 # nosec B608 — assembled from constants in code, values passed as parameters
        affected = cur.rowcount
    return {"status": "ok", "marked": affected}


@router.post("/ics/triage/false-positive/undo")
def ics_triage_false_positive_undo(body: _EventIdsBody, request: Request):
    """Restore events previously flagged false-positive. Admin only.

    Clears false_positive but leaves acknowledged untouched.
    """
    _require_admin(request)
    if not _ics_table_exists():
        raise HTTPException(status_code=400, detail="ICS detection not configured")
    if not body.event_ids:
        raise HTTPException(status_code=400, detail="event_ids must be non-empty")

    with db_cursor() as cur:
        cur.execute(
            "UPDATE ics_events SET false_positive = FALSE WHERE event_id = ANY(%s)",
            (body.event_ids,),
        )
        affected = cur.rowcount
    return {"status": "ok", "restored": affected}


@router.post("/ics/triage/trust-source")
def ics_triage_trust_source(body: _TrustSourceBody, request: Request):
    """Trust a source IP: acknowledge all its events and (best-effort) mark its
    communication pairs trusted in ics_baselines. Admin only."""
    _require_admin(request)
    if not _ics_table_exists():
        raise HTTPException(status_code=400, detail="ICS detection not configured")

    with db_cursor() as cur:
        # (1) Primary effect: acknowledge all events from this source.
        if body.protocol is not None:
            cur.execute(
                "UPDATE ics_events SET acknowledged = TRUE "
                "WHERE src_ip = %s::inet AND protocol = %s",
                (body.src_ip, body.protocol),
            )
        else:
            cur.execute(
                "UPDATE ics_events SET acknowledged = TRUE WHERE src_ip = %s::inet", (body.src_ip,)
            )
        affected = cur.rowcount

        # (2) Best-effort baseline trust upsert — never fail the endpoint on a
        # missing/empty ics_baselines.
        try:
            if body.protocol is not None:
                cur.execute(
                    "SELECT DISTINCT src_ip::text, dst_ip::text, protocol "
                    "FROM ics_events WHERE src_ip = %s::inet AND protocol = %s "
                    "AND dst_ip IS NOT NULL AND protocol IS NOT NULL",
                    (body.src_ip, body.protocol),
                )
            else:
                cur.execute(
                    "SELECT DISTINCT src_ip::text, dst_ip::text, protocol "
                    "FROM ics_events WHERE src_ip = %s::inet "
                    "AND dst_ip IS NOT NULL AND protocol IS NOT NULL",
                    (body.src_ip,),
                )
            pairs = cur.fetchall()
            for s_ip, d_ip, proto in pairs:
                cur.execute(
                    "UPDATE ics_baselines SET is_trusted = TRUE "
                    "WHERE src_ip = %s AND dst_ip = %s AND protocol = %s",
                    (s_ip, d_ip, proto),
                )
        except Exception as exc:
            logger.debug("trust-source baseline upsert skipped: %s", exc)
            cur.connection.rollback()
            # Re-apply the primary ack effect after rollback.
            if body.protocol is not None:
                cur.execute(
                    "UPDATE ics_events SET acknowledged = TRUE "
                    "WHERE src_ip = %s::inet AND protocol = %s",
                    (body.src_ip, body.protocol),
                )
            else:
                cur.execute(
                    "UPDATE ics_events SET acknowledged = TRUE WHERE src_ip = %s::inet",
                    (body.src_ip,),
                )
            affected = cur.rowcount
    return {"status": "ok", "acknowledged": affected, "src_ip": body.src_ip}


# ---------------------------------------------------------------------------
