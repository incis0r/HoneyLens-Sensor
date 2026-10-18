"""The AI analyzer gives every connection back, and its "mark as hunted" statement is SQL.

Found 2026-12-03 on two sensors: the analyzer had all 20 pooled connections checked out,
each `idle in transaction (aborted)` on the same statement, and logged "connection pool
exhausted" every 30 seconds instead of analysing anything. Two defects, one on top of the
other:

* `_update_hunt_status` ran `UPDATE … ORDER BY created_at DESC LIMIT 1`. PostgreSQL's UPDATE
  takes neither clause, so the statement was a syntax error on every call — fleet-wide, not
  one of 558 analyses had ever been marked as hunted.
* every function in the module closed its connection on the success path only, and this is
  a daemon: no request scope sweeps up after it. One failed statement, one connection gone.
"""

from __future__ import annotations

import re

import pytest

from honeylens.analysis import claude_analyzer as ca


class _Lease:
    def __init__(self, fail_on: str | None = None, rows=None):
        self.fail_on, self.rows = fail_on, rows or [(None,)]
        self.closed = False
        self.executed: list[str] = []
        self.commits = 0

    def cursor(self):
        return self

    def execute(self, sql, params=None):
        self.executed.append(sql)
        if self.fail_on and self.fail_on in sql:
            raise RuntimeError('syntax error at or near "ORDER"')

    def fetchone(self):
        return self.rows[0]

    def fetchall(self):
        return self.rows

    def commit(self):
        self.commits += 1

    def rollback(self):
        pass

    def close(self):
        self.closed = True


@pytest.fixture
def leases(monkeypatch):
    handed_out: list[_Lease] = []

    def install(**kw):
        def get():
            lease = _Lease(**kw)
            handed_out.append(lease)
            return lease

        monkeypatch.setattr(ca, "_get_db", get)
        return handed_out

    return install


def test_update_takes_no_order_by_or_limit_of_its_own():
    sql = ca._MARK_HUNTED_SQL
    outer = sql[: sql.index("(")]  # the UPDATE itself, before the subquery
    after = sql[sql.rindex(")") :]
    assert "ORDER BY" not in outer and "LIMIT" not in outer
    assert "ORDER BY" not in after and "LIMIT" not in after
    assert re.search(r"WHERE id = \(\s*SELECT id FROM claude_analysis_log", sql)


def test_marking_as_hunted_commits_and_returns_the_connection(leases):
    handed = leases()
    ca._update_hunt_status("ev1", "198.51.100.7", threat_level="high")
    assert [lease.closed for lease in handed] == [True]
    assert handed[0].commits == 1 and "UPDATE claude_analysis_log" in handed[0].executed[-1]


def test_a_failing_statement_is_reported_and_still_returns_the_connection(leases, caplog):
    handed = leases(fail_on="UPDATE")
    with caplog.at_level("WARNING"):
        ca._update_hunt_status("ev1", "198.51.100.7", already_hunted=True)
    assert [lease.closed for lease in handed] == [True]
    assert "Could not update hunt status" in caplog.text, "a failure nobody sees is how this hid"


@pytest.mark.parametrize(
    "call",
    [
        lambda: ca._is_hunting_ip("198.51.100.7"),
        lambda: ca.get_daily_spend(),
        lambda: ca.get_monthly_spend(),
        lambda: ca.get_cost_summary(),
        lambda: ca._load_event("ev1"),
        lambda: ca._store_suggested_rule("ev1", {"rule_name": "r", "regex_pattern": "a+"}, {}),
    ],
)
def test_every_reader_and_writer_returns_its_connection_when_the_query_fails(leases, call):
    handed = leases(fail_on="")  # every statement fails
    try:
        call()
    except (RuntimeError, IndexError):
        pass  # some let the error out; none may keep the connection
    assert handed and all(lease.closed for lease in handed)


def test_no_function_takes_a_connection_outside_the_guard():
    import ast
    import inspect

    takers = [
        fn.name
        for fn in ast.walk(ast.parse(inspect.getsource(ca)))
        if isinstance(fn, ast.FunctionDef | ast.AsyncFunctionDef)
        for call in ast.walk(fn)
        if isinstance(call, ast.Call) and getattr(call.func, "id", "") == "_get_db"
    ]
    assert takers == ["_db_conn"], (
        "take connections with `with _db_conn() as conn:` — this process has no request "
        f"scope to return a forgotten one (found in {takers})"
    )


def test_the_profile_query_names_columns_the_table_has():
    """`asn_org` is not a column of attacker_profiles (`as_org` is). The query failed for every
    profiled source since it was written, at DEBUG; found in the database's own error log."""
    import inspect

    src = inspect.getsource(ca._load_event_on)
    assert "as_org" in src and "asn_org" not in src.replace("`asn_org`", "")


class _Block:
    def __init__(self, type_, **kw):
        self.type = type_
        self.__dict__.update(kw)


class _Message:
    def __init__(self, blocks, stop_reason="end_turn", stop_details=None):
        self.content, self.stop_reason, self.stop_details = blocks, stop_reason, stop_details


def test_a_response_that_starts_with_thinking_is_still_read():
    """Current models think by default: the first block is `thinking` and has no `.text`.
    `content[0].text` would have failed on the first response of the cheaper model."""
    msg = _Message([_Block("thinking", thinking=""), _Block("text", text='{"verdict": "LOW"}')])
    assert ca.message_text(msg) == '{"verdict": "LOW"}'
    assert ca.message_text(_Message([_Block("text", text="a"), _Block("text", text="b")])) == "ab"


def test_a_refusal_is_reported_not_read_as_an_empty_answer():
    msg = _Message([], stop_reason="refusal", stop_details=_Block("refusal", category="cyber"))
    with pytest.raises(RuntimeError, match=r"declined.*cyber"):
        ca.message_text(msg)


def test_no_caller_reads_the_first_block_as_text():
    import inspect

    from honeylens.tools import attack_kb_builder

    for module in (ca, attack_kb_builder):
        src = inspect.getsource(module).replace("Not `content[0].text`", "")
        src = src.replace("`content[0].text` would", "")
        assert "content[0].text" not in src, module.__name__


def test_the_current_haiku_is_booked_at_its_own_rate():
    assert ca.estimate_cost("claude-haiku-5-5", 10**6, 10**6) == pytest.approx(0.60)
    assert ca.estimate_cost("claude-haiku-4-5-20251001", 10**6, 10**6) == pytest.approx(6.0)
    assert ca.estimate_cost("claude-sonnet-4-6", 10**6, 10**6) == pytest.approx(18.0)
    assert ca.estimate_cost("claude-sonnet-5-5", 10**6, 0) == pytest.approx(2.0)
