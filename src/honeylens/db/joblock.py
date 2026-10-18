"""One at a time: mutual exclusion between the jobs that rewrite the event store.

Why this exists: the nightly reprocess (01:00) and the retention run (03:30) are two timers
with nothing between them. A reprocess that takes more than two and a half hours — every one
after a rule change, on any sensor with more than a few hundred thousand rows — is still
rewriting pattern rows when retention starts deleting the events they belong to. Measured on
one sensor night after night (2026-12-04: 01:03 to 05:32 against 03:31). The same goes for
a targeted backfill started by hand while the timer's run is going, and for a second copy of
either job (`Persistent=true` plus a manual start).

How: PostgreSQL session advisory locks on a connection of the job's own. Not a pooled one —
returning a lease to the pool runs `DISCARD ALL`, which releases advisory locks — and not a
lock file, because the store is what is shared, not the filesystem: the stack owner differs
per host and a tool run from another account must still be excluded. The lock is the
session's, so a job that is killed cannot leave it behind.

Two kinds of key, both under one class id:

* a job's own key — "is another copy of me running?" Taken without waiting.
* ``STORE_MAINTENANCE`` — "is anyone rewriting the store?" Timer jobs wait for it (retention
  runs after the reprocess instead of skipping the night); a tool at an operator's keyboard
  takes it without waiting and says who has it.

The connection carries ``application_name = honeylens-job:<name>``, so the holder can be named
from `pg_stat_activity` without knowing anything about it.
"""

from __future__ import annotations

import contextlib
import logging
import time
from collections.abc import Callable, Iterator
from typing import Any

logger = logging.getLogger("honeylens.joblock")

# The profiler has used (714028, 1) since before this module; the class id is kept.
LOCK_CLASS = 714028
STORE_MAINTENANCE = "store-maintenance"
_KEYS = {
    "profiler": 1,
    STORE_MAINTENANCE: 2,
    "auto-backfill": 3,
    "db-retention": 4,
    "backfill-attacks": 5,
    "backfill-rule-profile": 6,
}


def _dedicated_connection(application_name: str) -> Any:
    import psycopg2

    from honeylens.database import _get_db_config

    conn = psycopg2.connect(**{**_get_db_config(), "application_name": application_name})
    conn.autocommit = True
    return conn


def lock_holder(conn: Any, name: str) -> str:
    """Who holds this lock, for a log line: "honeylens-job:auto-backfill (pid 123, since 01:03)"."""
    try:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT a.application_name, a.pid, to_char(a.backend_start, 'MM-DD HH24:MI')
                FROM pg_locks l JOIN pg_stat_activity a ON a.pid = l.pid
                WHERE l.locktype = 'advisory' AND l.granted
                  AND l.classid = %s AND l.objid = %s AND l.objsubid = 2
                LIMIT 1
                """,
                (LOCK_CLASS, _KEYS[name]),
            )
            row = cur.fetchone()
    except Exception as exc:  # naming the holder is a courtesy, never a reason to fail
        logger.debug("could not read the lock holder: %s", exc)
        return "unknown"
    if not row:
        return "nobody (released a moment ago)"
    return f"{row[0] or 'a session without a name'} (pid {row[1]}, connected {row[2]})"


@contextlib.contextmanager
def job_lock(
    name: str,
    *,
    owner: str | None = None,
    wait_seconds: float = 0.0,
    poll_seconds: float = 20.0,
    connect: Callable[[str], Any] | None = None,
    sleep: Callable[[float], None] = time.sleep,
    clock: Callable[[], float] = time.monotonic,
) -> Iterator[bool]:
    """Hold the lock ``name`` for the duration of the block; yields whether it was obtained.

    ``wait_seconds`` 0 means try once. Otherwise poll until the deadline and log the wait once
    at the start and once at the end, with the holder's name. The caller decides what not
    getting the lock means: a second copy of a timer job exits 0, a job that could not do its
    work exits non-zero.
    """
    if name not in _KEYS:
        raise KeyError(f"unknown job lock {name!r}; add it to honeylens.db.joblock._KEYS")
    conn = (connect or _dedicated_connection)(f"honeylens-job:{owner or name}")
    held = False
    try:
        started = clock()
        announced = False
        while True:
            with conn.cursor() as cur:
                cur.execute("SELECT pg_try_advisory_lock(%s, %s)", (LOCK_CLASS, _KEYS[name]))
                held = bool(cur.fetchone()[0])
            remaining = wait_seconds - (clock() - started)
            if held or remaining <= 0:
                break
            if not announced:
                logger.warning(
                    "waiting up to %d min for the %s lock, held by %s",
                    wait_seconds // 60,
                    name,
                    lock_holder(conn, name),
                )
                announced = True
            sleep(min(poll_seconds, remaining))
        if held and announced:
            logger.warning("got the %s lock after %d s", name, clock() - started)
        elif not held:
            logger.warning("the %s lock is held by %s", name, lock_holder(conn, name))
        yield held
    finally:
        # Closing the session releases the lock, whatever state the block left things in.
        try:
            conn.close()
        except Exception as exc:
            logger.debug("closing the lock connection failed: %s", exc)


@contextlib.contextmanager
def store_writer(
    job: str, *, wait_seconds: float = 0.0, **kwargs: Any
) -> Iterator[tuple[bool, str]]:
    """The two locks a job that rewrites the store needs, in the one order they are taken in.

    Yields ``(go, reason)``. ``reason`` is ``"already-running"`` when another copy of this job
    holds the job's own key, ``"store-busy"`` when another job kept the store past the
    deadline, and ``""`` when the block may write.
    """
    with job_lock(job, **kwargs) as own:
        if not own:
            yield False, "already-running"
            return
        with job_lock(STORE_MAINTENANCE, owner=job, wait_seconds=wait_seconds, **kwargs) as store:
            yield (True, "") if store else (False, "store-busy")
