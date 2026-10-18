"""One `db_cursor()` costs the query's own three statements, not seven.

A checkout used to run a liveness probe (BEGIN, SELECT 1, ROLLBACK) on the way out and
DISCARD ALL on the way back, every time: seven statements on the wire for one query. Both
were there for a reason — a connection can die while idle in the pool, and a borrower of a
raw connection can leave session state — and both reasons are narrower than "always":

* the probe runs only on a connection that has been idle longer than
  `LIVENESS_IDLE_SECONDS`;
* DISCARD ALL runs for raw leases (`get_db()`, `legacy_get_db()`), not for a `db_cursor()`
  whose borrower only ever had a cursor inside one transaction.

These tests pin both halves, and the cases where the cheap path must NOT be taken.
"""

from __future__ import annotations

from unittest.mock import MagicMock

import pytest

from honeylens import database as db


def _statements(raw) -> list[str]:
    return [
        c.args[0] for c in raw.cursor.return_value.__enter__.return_value.execute.call_args_list
    ]


@pytest.fixture
def pool(monkeypatch):
    raw = MagicMock()
    raw.closed = False
    raw.autocommit = False
    pool = MagicMock()
    pool.getconn.return_value = raw
    monkeypatch.setattr(db, "get_pool", lambda: pool)
    db._returned_at.pop(raw, None)
    return pool


@pytest.fixture
def clock(monkeypatch):
    now = [1000.0]
    monkeypatch.setattr(db.time, "monotonic", lambda: now[0])
    return now


def test_a_connection_never_seen_before_is_probed(pool):
    db.get_db().close()
    assert "SELECT 1" in _statements(pool.getconn.return_value)


def test_a_connection_returned_a_moment_ago_is_not_probed_again(pool, clock):
    raw = pool.getconn.return_value
    db.get_db().close()
    raw.reset_mock()
    clock[0] += db.LIVENESS_IDLE_SECONDS - 1
    with db.db_cursor():
        pass
    assert _statements(raw) == [], "no probe on borrow and no DISCARD ALL on a clean return"
    raw.commit.assert_called_once()
    pool.putconn.assert_called_with(raw, close=False)


def test_a_connection_idle_past_the_limit_is_probed(pool, clock):
    raw = pool.getconn.return_value
    db.get_db().close()
    raw.reset_mock()
    clock[0] += db.LIVENESS_IDLE_SECONDS + 1
    with db.db_cursor():
        pass
    assert _statements(raw) == ["SELECT 1"]


def test_an_aborted_transaction_is_always_cleared_on_borrow(pool, clock):
    raw = pool.getconn.return_value
    db.get_db().close()
    raw.reset_mock()
    lease = db.get_db()
    raw.rollback.assert_called()  # free when idle, and the only thing that clears an abort
    lease.close()


def test_a_raw_lease_is_still_reset_on_return(pool, clock):
    raw = pool.getconn.return_value
    db.get_db().close()
    raw.reset_mock()
    db.legacy_get_db().close()
    assert _statements(raw) == ["DISCARD ALL"]


def test_an_autocommit_cursor_is_not_a_clean_lease(pool, clock):
    raw = pool.getconn.return_value
    db.get_db().close()
    raw.reset_mock()
    with db.db_cursor(autocommit=True):
        pass
    assert _statements(raw) == ["DISCARD ALL"]


def test_autocommit_switched_on_behind_the_lease_is_noticed(pool, clock):
    raw = pool.getconn.return_value
    db.get_db().close()
    raw.reset_mock()
    with db.db_cursor():
        raw.autocommit = True  # what `cur.connection.autocommit = True` does
    assert _statements(raw) == ["DISCARD ALL"]
    assert raw.autocommit is False


def test_cursor_factory_is_cleared_on_the_clean_path_too(pool, clock):
    raw = pool.getconn.return_value
    db.get_db().close()
    with db.db_cursor():
        raw.cursor_factory = object()
    assert raw.cursor_factory is None


def test_a_dropped_lease_says_where_it_was_taken(pool, caplog):
    def leak():
        db.get_db()  # never closed

    with caplog.at_level("WARNING", logger="honeylens.database"):
        leak()
        import gc

        gc.collect()
    assert "dropped without close()" in caplog.text
    assert "test_lease_fast_path.py" in caplog.text
    pool.putconn.assert_not_called()  # not returned: a cursor made from it may be in use
