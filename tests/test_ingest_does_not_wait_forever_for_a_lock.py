"""The host ingest must not hang on a lock a container holds.

Every decoy container mounts the same ``hp-logs`` directory, and the host ingest walks the
queue files one after another in one thread. Until 2026-11-25 it took each file's lock with a
blocking ``flock``: one container that hung while holding a lock — or code inside one decoy
taking the lock on another decoy's file — stopped ingestion for every decoy on the host, with
the service still ``active``. (Two ingest trees on the fleet sat stuck on a ``flock`` for a
week in November.)

On the host side the lock now has a deadline; a file whose lock cannot be had is skipped with
an error and the pass goes on to the next file.
"""

from __future__ import annotations

import fcntl
import json
import time

import pytest

from honeylens.eventlog_lock import LockTimeout, append_line, log_lock
from honeylens.ingest import honeypot


class _Held:
    """Another open file description holding the writer lock, as a hung container would."""

    def __init__(self, path, suffix=".lock"):
        self._fh = open(str(path) + suffix, "a")
        fcntl.flock(self._fh, fcntl.LOCK_EX)

    def release(self):
        fcntl.flock(self._fh, fcntl.LOCK_UN)
        self._fh.close()


def test_a_lock_with_a_deadline_gives_up(tmp_path):
    path = tmp_path / "honeypot-a.json"
    held = _Held(path)
    started = time.monotonic()
    try:
        with pytest.raises(LockTimeout), log_lock(path, timeout=0.2):
            pass
    finally:
        held.release()

    assert time.monotonic() - started < 2


def test_a_lock_with_a_deadline_is_taken_when_free(tmp_path):
    path = tmp_path / "honeypot-a.json"

    with log_lock(path, timeout=0.2):
        with pytest.raises(LockTimeout), log_lock(path, timeout=0.1):
            pass
    with log_lock(path, timeout=0.2):
        pass


def test_a_writer_still_waits(tmp_path):
    # A decoy that gave up would drop the event; only the host side has a deadline.
    path = tmp_path / "honeypot-a.json"

    append_line(path, '{"id":1}')

    assert path.read_text() == '{"id":1}\n'


class _Db:
    def cursor(self):
        return self

    def commit(self):
        pass

    def rollback(self):
        pass

    def close(self):
        pass


def test_the_ingest_skips_a_locked_queue_and_drains_the_others(tmp_path, monkeypatch, caplog):
    locked = tmp_path / "honeypot-a.json"
    free = tmp_path / "honeypot-b.json"
    append_line(locked, json.dumps({"id": "a"}))
    append_line(free, json.dumps({"id": "b"}))
    seen = []
    monkeypatch.setattr(honeypot, "HONEYPOT_LOG_GLOBS", [str(tmp_path / "*.json")])
    monkeypatch.setattr(honeypot, "HOST_LOCK_TIMEOUT", 0.2)
    monkeypatch.setattr(honeypot, "get_db", lambda: _Db())
    monkeypatch.setattr(honeypot, "_allowed_cleanup_dirs", lambda: {str(tmp_path)})
    monkeypatch.setattr(
        honeypot, "process_record", lambda cur, data: seen.append(data["id"]) or True
    )

    held = _Held(locked)
    started = time.monotonic()
    try:
        with caplog.at_level("ERROR"):
            honeypot.ingest()
    finally:
        held.release()

    assert seen == ["b"]
    assert time.monotonic() - started < 5
    assert free.read_text() == ""
    assert locked.read_text() != "", "the locked queue keeps its records for the next pass"
    assert any("honeypot-a.json" in r.getMessage() for r in caplog.records)
