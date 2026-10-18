"""
routes/_helpers.py — Shared helpers for all route modules
==========================================================
Extracted from api.py to eliminate duplication across route modules.
These are internal helpers, not API endpoints.
"""

from __future__ import annotations

import contextvars
import html as html_module
import ipaddress
import logging
import re
import secrets
from typing import Any

from fastapi import Request
from fastapi.responses import HTMLResponse

from honeylens import config
from honeylens.database import legacy_get_db, return_db

logger = logging.getLogger("api")

# ─── Input Validation ────────────────────────────────────────────────────

_EVENT_ID_RE = re.compile(r"^[a-zA-Z0-9_]{3,64}$")
_PROTOCOL_RE = re.compile(r"^[A-Za-z0-9./ +-]{1,64}$")

# ─── Subnet exclusion (display filter) ───────────────────────────────────
# Was a module-level `_LOCAL_SUBNET = "192.168.0.0/24"` copied into three route modules, so
# every sensor filtered OUR lab range no matter whose network it stood in — on a client
# sensor the predicate matched nothing and the dashboards showed all the internal management
# and monitoring traffic. Now it comes from config.DASHBOARD_EXCLUDE_SUBNETS and takes a
# list, because a sensor can sit in more than one internal range.
#
# These are display filters only; the events remain ingested, stored and classified. Use the
# predicate `NOT (src_ip <<= ANY(%s::inet[]))` in your query and pass EXCLUDED_SUBNETS as the
# parameter. An empty list is honoured as "exclude nothing": no array element can match, so
# the NOT keeps every row.
EXCLUDED_SUBNETS: list[str] = list(config.DASHBOARD_EXCLUDE_SUBNETS)

# ─── Provenance filter (Phase C) ─────────────────────────────────────────
# The subnet filter above answers "is this one of MY internal ranges?", which is a
# per-deployment fact and stays. It cannot answer "was this us?": our own traffic arrives from
# public addresses too — our fronts, our jump hosts, the operator's own connection — and a CIDR
# list evaluated at report time changes under the data. That is why 2,139,975 rows, 12.8% of
# everything recorded, read as actors: `ANOMALY` 99.7% own traffic, `SURICATA_ALERT` 97.9%,
# `SCANNER` 83.1%.
#
# `source_class` is written by the ingest that saw the event, and NULL means external — a real
# actor. The predicate takes no query parameter, so unlike EXCLUDED_SUBNETS a call site cannot
# forget to extend its parameter list.
EXTERNAL_ONLY = "source_class IS NULL"

_SOURCE_CLASS_PRESENT: bool | None = None


def _source_class_column_present() -> bool:
    """Whether migration 0013 has run here, probed once per process.

    A query naming a column that does not exist fails outright, which would blank every panel
    that filters — so on an un-migrated sensor the predicate degrades to TRUE and the dashboards
    keep working, showing own traffic exactly as they did before Phase C.
    """
    global _SOURCE_CLASS_PRESENT
    if _SOURCE_CLASS_PRESENT is None:
        conn = None
        try:
            conn = legacy_get_db()
            cur = conn.cursor()
            cur.execute("""
                SELECT 1 FROM information_schema.columns
                 WHERE table_name = 'sensor_events' AND column_name = 'source_class'
            """)
            _SOURCE_CLASS_PRESENT = cur.fetchone() is not None
        except Exception as exc:
            logger.warning("source_class probe failed, filtering nothing: %s", exc)
            _SOURCE_CLASS_PRESENT = False
        finally:
            if conn is not None:
                return_db(conn)
        if not _SOURCE_CLASS_PRESENT:
            logger.warning(
                "sensor_events has no source_class column — dashboards will include our own "
                "traffic until migration 0013 runs"
            )
    return _SOURCE_CLASS_PRESENT


def external_only(alias: str = "") -> str:
    """`EXTERNAL_ONLY`, optionally qualified with a table alias.

    `routes/classifier.py` joins and writes `se.src_ip`, where a bare column name would be
    ambiguous. Returns `TRUE` where the column does not exist yet, so the predicate can be
    dropped into a WHERE clause unconditionally.
    """
    if not _source_class_column_present():
        return "TRUE"
    return f"{alias}.{EXTERNAL_ONLY}" if alias else EXTERNAL_ONLY


def valid_event_id(event_id: str) -> bool:
    return bool(_EVENT_ID_RE.match(event_id))


def valid_protocol(name: str) -> bool:
    return bool(_PROTOCOL_RE.match(name))


def valid_ip(ip: str) -> bool:
    try:
        ipaddress.ip_address(ip.split("/")[0] if ip and "/" in ip else ip)
        return True
    except ValueError:
        return False


def strip_cidr(ip: str) -> str:
    """Strip CIDR suffix: '1.2.3.4/32' → '1.2.3.4'."""
    if ip and "/" in ip:
        return ip.split("/")[0]
    return ip or ""


# ─── Database ────────────────────────────────────────────────────────────

# Connections handed out by db() during one HTTP request.
#
# db() returns a NEW psycopg2 connection (legacy_get_db), and 98 route handlers
# take one without a try/finally. On the happy path CPython's refcounting closes
# it when the handler returns. On the error path it does not: the traceback holds
# the frame, the frame holds the connection, and it stays open in
# "idle in transaction (aborted)" for as long as the exception is referenced.
#
# Observed on sensor-a 2026-08-27: one failing query (a missing mitm_events column)
# leaked one connection per dashboard poll — 11 in six hours — until the API
# could no longer serve anything and /ics/stats, /ai/stats and / all timed out.
# A ten-day-old aborted connection had been sitting on another host too.
#
# The middleware in api.py opens a scope per request and closes whatever is left
# in it, so a leak is impossible regardless of what a handler does. This is a
# safety net, not a licence: new code should use `with db_cursor() as cur`.
_request_conns: contextvars.ContextVar[list | None] = contextvars.ContextVar(
    "_hl_request_conns", default=None
)


def begin_request_conn_scope():
    """Start tracking db() connections for the current request. Returns a token."""
    return _request_conns.set([])


def close_request_conns(token) -> int:
    """Roll back and return every connection db() handed out in this scope.

    Returns how many were still open — a non-zero count means a handler leaked,
    which is worth logging even though it is now harmless.
    """
    conns: Any = _request_conns.get() or []
    try:
        _request_conns.reset(token)
    except ValueError:
        pass  # scope crossed a task boundary; the list is still ours to drain
    leaked = 0
    for conn in conns:
        try:
            if conn.closed:
                return_db(conn)  # also discard a broken underlying connection
                continue
            leaked += 1
            try:
                conn.rollback()
            except Exception as exc:  # the connection may already be unusable
                logging.getLogger(__name__).debug("ignored: %s", exc)
            return_db(conn)
        except Exception as exc:  # cleanup must never raise into the response path
            logging.getLogger(__name__).debug("ignored: %s", exc)
    return leaked


def db():
    """Return a pooled database connection.

    Registered with the current request scope when there is one, so it cannot be
    leaked by a handler that raises before closing it.
    """
    conn = legacy_get_db()
    bucket = _request_conns.get()
    if bucket is not None:
        bucket.append(conn)
    return conn


# ─── Errors ──────────────────────────────────────────────────────────────


def error_text(exc: BaseException, where: str) -> str:
    """What a response may say about an exception: that there was one, and its reference.

    Some forty handlers used to put ``str(e)`` into the response. For a database error that
    is the failing statement with its table and column names, for a file error a path on the
    sensor, for an upstream error a URL with whatever was in it — handed to whoever is logged
    in, and through the read API to key holders who are not operators at all. The text now
    stays in the log, with the traceback; the response carries an id that finds it there:

        journalctl … | grep 'error_id=3f9a1c2e'

    Use it in the shape the handler already answers with, so no client has to change:

        return {"error": error_text(e, "ai_zero_days")}
        raise HTTPException(status_code=500, detail=error_text(e, "hunt")) from e

    Not for a 4xx that tells the caller what is wrong with their own input ("invalid regex:
    …"): that message is the point of the response and contains nothing they did not send.
    """
    ref = secrets.token_hex(4)
    logger.error("error_id=%s in %s: %s", ref, where, exc, exc_info=exc)
    return f"internal error (error_id={ref})"


# ─── Request Helpers ─────────────────────────────────────────────────────


def wants_html(request: Request | None) -> bool:
    """Whether to serve the WebUI (HTML) rather than the JSON API for a dual
    endpoint.

    Serve HTML **only** when the client explicitly asks for it: ``?format=html``,
    or an Accept header that contains ``text/html`` (top-level browser page
    navigation). Everything else gets JSON — crucially including ``Accept: */*``,
    which is what the dashboards' own ``fetch()``/XHR data calls (and curl, and
    header-less internal fan-out requests) send. Defaulting ``*/*`` to HTML breaks
    those data widgets ("Error loading events"), so it must map to JSON.
    """
    if request is None:
        return False
    fmt = request.query_params.get("format")
    if fmt == "html":
        return True
    if fmt == "json":
        return False
    accept = request.headers.get("accept", "")
    # Only a genuine page navigation asks for text/html (and not JSON-first).
    if "text/html" in accept and "application/json" not in accept.split("text/html")[0]:
        return True
    return False


def esc(value) -> str:
    """HTML-escape a value."""
    return html_module.escape(str(value)) if value is not None else ""


def html_response(
    title: str,
    data,
    request: Request,
    table_type: str = "auto",
    back_url: str = "/",
    extra_html_top: str = "",
):
    """Generate HTML or JSON response based on client preference."""
    if not wants_html(request):
        return data
    from honeylens.webui.endpoint_generic import _generate_endpoint_html

    content = _generate_endpoint_html(title, data, table_type, back_url, str(request.url.path))
    if extra_html_top:
        content = content.replace(
            '<div class="container">', f'<div class="container">{extra_html_top}', 1
        )
    return HTMLResponse(content=content)
