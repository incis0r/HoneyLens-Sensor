"""What makes the lease's fast path safe, and what keeps the HTTP layer where it now is.

Three structural rules over the package source:

1. Nothing executed inside `with db_cursor()` may outlive the transaction. A connection
   borrowed that way goes back to the pool without DISCARD ALL (tests/test_lease_fast_path.py),
   so a session-level `SET`, `LISTEN`, `PREPARE`, a session advisory lock or a temporary
   table without `ON COMMIT DROP` would follow the connection to an unrelated borrower. Use
   `SET LOCAL`, `pg_advisory_xact_lock`, or take a raw lease with `get_db()`.
2. A route handler does not put the text of an exception into its response. Use
   `routes._helpers.error_text`, which logs it and returns a reference.
3. A route module takes raw connections only where it is listed here, with the reason.
"""

from __future__ import annotations

import ast
import pathlib
import re

SRC = pathlib.Path(__file__).resolve().parent.parent / "src" / "honeylens"
HTTP_LAYER = [
    *sorted((SRC / "routes").rglob("*.py")),
    SRC / "api.py",
    SRC / "auth" / "admin_routes.py",
]

_SESSION_STATE = re.compile(
    r"^\s*(SET\s+(?!LOCAL\b)|RESET\s|LISTEN\s|PREPARE\s|DECLARE\s.*\bWITH\s+HOLD)"
    r"|pg_(try_)?advisory_lock(_shared)?\s*\("
    r"|CREATE\s+(GLOBAL\s+|LOCAL\s+)?TEMP(ORARY)?\s+TABLE(?![^;]*ON\s+COMMIT\s+DROP)",
    re.IGNORECASE | re.DOTALL,
)


def _is_db_cursor(item: ast.withitem) -> bool:
    call = item.context_expr
    if not isinstance(call, ast.Call):
        return False
    name = getattr(call.func, "id", None) or getattr(call.func, "attr", None)
    autocommit = any(
        k.arg == "autocommit" and getattr(k.value, "value", None) is True for k in call.keywords
    )
    return name == "db_cursor" and not autocommit  # an autocommit context is reset on return


def _strings(node: ast.AST):
    for sub in ast.walk(node):
        if isinstance(sub, ast.Constant) and isinstance(sub.value, str):
            yield sub.lineno, sub.value


def test_nothing_inside_db_cursor_outlives_the_transaction():
    offenders = []
    for path in sorted(SRC.rglob("*.py")):
        tree = ast.parse(path.read_text())
        for node in ast.walk(tree):
            if isinstance(node, ast.With) and any(_is_db_cursor(i) for i in node.items):
                for lineno, text in _strings(node):
                    if _SESSION_STATE.search(text):
                        offenders.append(f"{path.relative_to(SRC)}:{lineno}: {text.strip()[:60]}")
    assert not offenders, "session state set through db_cursor():\n" + "\n".join(offenders)


def test_the_rule_recognises_what_it_is_meant_to():
    bad = [
        "SET statement_timeout = '120s'",
        "  set search_path to x",
        "SELECT pg_advisory_lock(714028, 1)",
        "SELECT pg_try_advisory_lock(1)",
        "CREATE TEMP TABLE t (x int)",
        "LISTEN events",
    ]
    good = [
        "SET LOCAL statement_timeout = '120s'",
        "SELECT pg_advisory_xact_lock(1)",
        "CREATE TEMP TABLE t (x int) ON COMMIT DROP",
        "UPDATE users SET name = %s",
        "INSERT INTO t VALUES (1) ON CONFLICT (id) DO UPDATE SET x = 1",
    ]
    assert all(_SESSION_STATE.search(s) for s in bad)
    assert not any(_SESSION_STATE.search(s) for s in good)


def _mentions_exception(node: ast.AST, name: str) -> bool:
    """Does this expression turn the caught exception into text? `str(e)`, f"{e}", `repr(e)`.

    Whatever sits inside an `error_text(…)` call is the sanctioned use and is not looked at.
    """
    if isinstance(node, ast.Call):
        fn = getattr(node.func, "id", None) or getattr(node.func, "attr", None)
        if fn == "error_text":
            return False
        if fn in {"str", "repr"} and any(
            isinstance(a, ast.Name) and a.id == name for a in node.args
        ):
            return True
    if isinstance(node, ast.FormattedValue) and isinstance(node.value, ast.Name):
        return node.value.id == name
    return any(_mentions_exception(child, name) for child in ast.iter_child_nodes(node))


# Deliberate: the message describes the caller's own input (or our own configuration text to
# an administrator), and is the point of the response. (file, function).
_ECHOES_CALLER_INPUT = {
    ("routes/ai/rules.py", "ai_approve_rule"),  # "Invalid regex: …", guardrail verdict
    ("routes/ai/rules.py", "_approve"),  # its worker function
    ("routes/ai/search.py", "ai_search"),  # parameter validation
    ("routes/honeypot_api.py", "_resolve_effective_honeypot"),  # unknown honeypot name
    ("routes/honeypot_api.py", "_parse_ts"),
    ("api.py", "_do_deep_analyze"),  # our own "backend not configured" text, admin only
    ("auth/admin_routes.py", "list_honeypot_api_keys"),  # names the missing migration
    ("auth/admin_routes.py", "create_honeypot_api_key"),
}


def test_no_handler_answers_with_the_text_of_an_exception():
    offenders = []
    for path in HTTP_LAYER:
        rel = str(path.relative_to(SRC))
        tree = ast.parse(path.read_text())
        for fn in ast.walk(tree):
            if not isinstance(fn, ast.FunctionDef | ast.AsyncFunctionDef):
                continue
            for handler in ast.walk(fn):
                if not isinstance(handler, ast.ExceptHandler) or not handler.name:
                    continue
                for stmt in ast.walk(handler):
                    if isinstance(stmt, ast.Return | ast.Raise) and stmt is not None:
                        value = stmt.value if isinstance(stmt, ast.Return) else stmt.exc
                        if value is not None and _mentions_exception(value, handler.name):
                            if (rel, fn.name) not in _ECHOES_CALLER_INPUT:
                                offenders.append(f"{rel}:{stmt.lineno} in {fn.name}")
    assert not offenders, "exception text in a response — use error_text(e, where):\n" + "\n".join(
        sorted(set(offenders))
    )


# Raw connections left in route modules, each because the connection is handed to code that
# takes one. Every one is closed in try/finally. (file, function).
_RAW_BY_DESIGN = {
    ("routes/hunting.py", "attacker_hunting_bulk_hunt"),  # enqueue(conn, …) commits on it
    ("routes/hunting.py", "_queue"),  # its worker function
    ("routes/hunting.py", "attacker_fingerprints_api"),  # get_ip_fingerprints(conn, ip)
    ("routes/_helpers.py", "db"),  # the request-scoped raw lease itself
    ("routes/_helpers.py", "_source_class_column_present"),
}


def test_route_modules_take_raw_connections_only_where_listed():
    found = set()
    for path in sorted((SRC / "routes").rglob("*.py")):
        rel = str(path.relative_to(SRC))
        for fn in ast.walk(ast.parse(path.read_text())):
            if not isinstance(fn, ast.FunctionDef | ast.AsyncFunctionDef):
                continue
            for call in ast.walk(fn):
                if isinstance(call, ast.Call) and getattr(call.func, "id", None) in {
                    "db",
                    "legacy_get_db",
                    "get_db",
                }:
                    found.add((rel, fn.name))
    assert found <= _RAW_BY_DESIGN, (
        f"new raw connection in a route: {sorted(found - _RAW_BY_DESIGN)}"
    )
