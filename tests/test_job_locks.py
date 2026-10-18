"""Jobs that rewrite the event store run one at a time.

The nightly reprocess starts at 01:00 and, after a rule change, runs for hours; retention
starts at 03:30 and deletes events. On 2026-12-04 one sensor's reprocess ran 01:03 to 05:32
and retention went through the middle of it at 03:31. Nothing excluded a second copy of
either job, or a targeted backfill typed by an operator, either.

`honeylens.db.joblock` holds PostgreSQL session advisory locks on a connection of the job's
own. These tests drive it with a fake session so the rules are pinned without a database:
who waits, who gives up, and that the lock's connection is always closed (which is what
releases the lock).
"""

from __future__ import annotations

import inspect

import pytest

from honeylens.db import joblock
from honeylens.tools import auto_backfill, db_archive


class _Server:
    """The lock table of a fake PostgreSQL: which session holds which (class, key)."""

    def __init__(self):
        self.held: dict[tuple[int, int], _Session] = {}
        self.sessions: list[_Session] = []

    def connect(self, application_name: str) -> _Session:
        s = _Session(self, application_name)
        self.sessions.append(s)
        return s


class _Session:
    def __init__(self, server: _Server, name: str):
        self.server, self.name, self.closed = server, name, False
        self._result: tuple | None = None

    def cursor(self):
        return self

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def execute(self, sql, params=None):
        if "pg_try_advisory_lock" in sql:
            owner = self.server.held.setdefault(tuple(params), self)
            self._result = (owner is self,)
        elif "pg_locks" in sql:
            owner = self.server.held.get(tuple(params))
            self._result = (owner.name, 4242, "12-04 01:03") if owner else None
        else:
            raise AssertionError(f"unexpected statement: {sql}")

    def fetchone(self):
        return self._result

    def close(self):
        self.closed = True
        for key in [k for k, v in self.server.held.items() if v is self]:
            del self.server.held[key]


class _Clock:
    def __init__(self):
        self.now = 0.0
        self.on_sleep = None

    def __call__(self):
        return self.now

    def sleep(self, seconds):
        assert seconds > 0, "a zero sleep would spin"
        self.now += seconds
        if self.on_sleep:
            self.on_sleep(self.now)


def _lock(server, name, clock=None, **kw):
    clock = clock or _Clock()
    return joblock.job_lock(name, connect=server.connect, sleep=clock.sleep, clock=clock, **kw)


def test_a_free_lock_is_taken_and_released_with_the_session():
    server = _Server()
    with _lock(server, "db-retention") as held:
        assert held is True
        assert server.held, "the lock is held inside the block"
    assert not server.held and all(s.closed for s in server.sessions)


def test_a_second_copy_does_not_get_the_lock_and_does_not_wait():
    server = _Server()
    clock = _Clock()
    with _lock(server, "auto-backfill") as first, _lock(server, "auto-backfill", clock) as second:
        assert first is True and second is False
    assert clock.now == 0, "without wait_seconds the lock is tried once"


def test_a_waiting_job_gets_the_lock_when_the_holder_finishes():
    server = _Server()
    holder = _lock(server, joblock.STORE_MAINTENANCE)
    holder.__enter__()
    clock = _Clock()
    # The reprocess finishes after the third poll.
    clock.on_sleep = lambda now: holder.__exit__(None, None, None) if now >= 60 else None
    with _lock(
        server, joblock.STORE_MAINTENANCE, clock, wait_seconds=4 * 3600, poll_seconds=20
    ) as held:
        assert held is True
    assert clock.now == 60


def test_a_waiting_job_gives_up_at_the_deadline_and_never_sleeps_past_it():
    server = _Server()
    with _lock(server, joblock.STORE_MAINTENANCE):
        clock = _Clock()
        with _lock(
            server, joblock.STORE_MAINTENANCE, clock, wait_seconds=50, poll_seconds=20
        ) as held:
            assert held is False
        assert clock.now == 50


def test_the_lock_session_is_closed_when_the_job_raises():
    server = _Server()
    with pytest.raises(RuntimeError), _lock(server, "db-retention"):
        raise RuntimeError("the job died")
    assert not server.held and server.sessions[0].closed


def test_the_holder_can_be_named(caplog):
    server = _Server()
    with _lock(server, joblock.STORE_MAINTENANCE, owner="auto-backfill"):
        with caplog.at_level("WARNING"), _lock(server, joblock.STORE_MAINTENANCE) as held:
            assert held is False
    assert "honeylens-job:auto-backfill" in caplog.text and "4242" in caplog.text


def test_an_unknown_lock_name_is_a_programming_error():
    with pytest.raises(KeyError), joblock.job_lock("no-such-job", connect=_Server().connect):
        pass


def test_the_profiler_keeps_the_key_it_has_always_used():
    # attacker_profiler takes (714028, 1) itself; a new job must not be given the same key.
    assert joblock.LOCK_CLASS == 714028 and joblock._KEYS["profiler"] == 1
    assert len(set(joblock._KEYS.values())) == len(joblock._KEYS)


def test_store_writer_reports_a_second_copy_and_a_busy_store_apart():
    server = _Server()
    kw = {"connect": server.connect}
    with joblock.store_writer("auto-backfill", **kw) as (go, why):
        assert (go, why) == (True, "")
        with joblock.store_writer("auto-backfill", **kw) as second:
            assert second == (False, "already-running")
        with joblock.store_writer("db-retention", **kw) as other:
            assert other == (False, "store-busy")
    with joblock.store_writer("db-retention", **kw) as after:
        assert after == (True, ""), "the store is free again once the first job is done"


def test_retention_does_not_touch_the_store_without_the_lock(monkeypatch):
    server = _Server()
    monkeypatch.setattr(joblock, "_dedicated_connection", server.connect)
    monkeypatch.setattr("honeylens.db.maintenance_log.record", lambda *a, **k: True)
    monkeypatch.setattr(
        db_archive,
        "_archive_and_retain",
        lambda args: (_ for _ in ()).throw(AssertionError("ran without the lock")),
    )
    monkeypatch.setattr(
        "sys.argv", ["db-archive", "--retention-days", "30", "--lock-wait-minutes", "0"]
    )
    with joblock.store_writer("auto-backfill", connect=server.connect):
        assert db_archive.main() == 1, "a skipped night is a failed unit, not a quiet success"


def test_a_dry_run_reads_only_and_takes_no_lock(monkeypatch):
    monkeypatch.setattr(
        joblock,
        "_dedicated_connection",
        lambda name: (_ for _ in ()).throw(AssertionError("a dry run opened a lock session")),
    )
    monkeypatch.setattr(db_archive, "_archive_and_retain", lambda args: 0)
    monkeypatch.setattr("sys.argv", ["db-archive", "--dry-run", "--retention-days", "30"])
    assert db_archive.main() == 0


def test_both_timer_jobs_go_through_store_writer():
    assert 'store_writer("db-retention"' in inspect.getsource(db_archive.main)
    assert 'store_writer("auto-backfill"' in inspect.getsource(auto_backfill.main)
