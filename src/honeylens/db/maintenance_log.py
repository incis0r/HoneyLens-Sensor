"""Write one row to ``maintenance_log`` (migration 0017): what a job did to the store.

Best effort by design. The record must never be the reason a retention run or a reprocess
fails, and a sensor whose schema is one migration behind still has to do its nightly work —
it then says so once per run, at WARNING, instead of recording.
"""

from __future__ import annotations

import json
import logging
from typing import Any

logger = logging.getLogger("honeylens.maintenance")


def record(
    job: str,
    action: str,
    obj: str | None = None,
    *,
    rows: int | None = None,
    size_bytes: int | None = None,
    **detail: Any,
) -> bool:
    """Append a row; returns whether it was written."""
    from honeylens.database import db_cursor

    try:
        with db_cursor() as cur:
            cur.execute(
                "INSERT INTO maintenance_log (job, action, object, rows, bytes, detail) "
                "VALUES (%s, %s, %s, %s, %s, %s::jsonb)",
                (job, action, obj, rows, size_bytes, json.dumps(detail, default=str)),
            )
        return True
    except Exception as exc:
        logger.warning(
            "maintenance_log not written for %s/%s (%s) — is migration 0017 applied?",
            job,
            action,
            str(exc).strip().splitlines()[0] if str(exc).strip() else type(exc).__name__,
        )
        return False
