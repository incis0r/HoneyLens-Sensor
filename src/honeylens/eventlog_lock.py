"""Cross-process log coordination, shared by container writers and host ingest.

The sidecar is never removed: locking the data inode would fail when cleanup has to
replace a file. All appenders must flush before releasing this lock. A separate
consumer lock serializes complete ingest transactions without blocking writers.
"""

import fcntl
import time
from contextlib import contextmanager
from pathlib import Path


class LockTimeout(TimeoutError):
    """The lock was still held when the deadline passed."""


@contextmanager
def log_lock(path: str | Path, *, consumer: bool = False, timeout: float | None = None):
    """Hold the sidecar lock of ``path``.

    Without ``timeout`` this waits, which is right for a decoy appending an event: giving up
    would drop it. The host ingest passes a deadline. Every container mounts the same log
    directory, so a lock held by a hung container — or taken on purpose from inside one —
    must cost the host that one queue for that pass and not the whole ingest.
    """
    suffix = ".ingest.lock" if consumer else ".lock"
    lock_path = Path(str(path) + suffix)
    with lock_path.open("a") as lock:
        if timeout is None:
            fcntl.flock(lock, fcntl.LOCK_EX)
        else:
            deadline = time.monotonic() + timeout
            while True:
                try:
                    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    if time.monotonic() >= deadline:
                        raise LockTimeout(f"{lock_path} still locked after {timeout:g} s") from None
                    time.sleep(0.05)
        try:
            yield
        finally:
            fcntl.flock(lock, fcntl.LOCK_UN)


def append_line(path: str | Path, line: str) -> None:
    """Append and flush a complete JSON line under the cleanup lock."""
    with log_lock(path), Path(path).open("a", encoding="utf-8") as fh:
        fh.write(line + "\n")
