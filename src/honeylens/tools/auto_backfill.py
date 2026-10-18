#!/usr/bin/env python3
"""auto_backfill.py — nightly, self-triggering reclassification backfill.

Runs daily (systemd timer, 01:00). It answers one question: *did the attack
classification change centrally since the last backfill?* If yes, stored events may
now carry stale/wrong ``attack_types``, so it reruns the existing
:mod:`honeylens.tools.backfill_attacks` reprocess over the events. If the rules are
unchanged it does nothing and exits — cheap to run every night.

"Changed centrally" is decided by a fingerprint of the text-rule registry
(``classification.text_rules._RULES`` — the same multiset the golden-snapshot test
pins) plus ``LOGIC_VERSION`` below. Bump ``LOGIC_VERSION`` to force a one-off backfill
after a classification change the rule fingerprint does not capture (binary detectors,
scoring). The last-applied fingerprint lives in the ``classification_state`` table, so
the decision is central and survives restarts.

    honeylens-auto-backfill              # DRY-RUN: report what it would do, write nothing (E1)
    honeylens-auto-backfill --apply      # actually backfill, if the rules changed
    honeylens-auto-backfill --apply --force   # actually backfill regardless
    honeylens-auto-backfill --check      # print status and exit (never backfills)

Writing is opt-in (``--apply``): a bare run — a human testing it, or a timer that lost its
flag — must not modify data. This is the job whose first unattended run wiped decoy tags; the
scheduled unit passes ``--apply`` explicitly, so the write intent lives in the reviewed unit.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import logging
import sys

logging.basicConfig(
    level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s", datefmt="%H:%M:%S"
)
logger = logging.getLogger("auto-backfill")

# Bump to force a backfill on the next run when the change is NOT in the text-rule
# registry (e.g. a binary_detectors.py or classification/scoring.py fix).
#
# 2 (2026-11-04): the ICS verdict guard in attack_classifier, and `backfill_attacks`
# classifying with the row's protocol, metadata and dst_port instead of the payload alone.
# Neither is visible to the rule fingerprint: the rules did not change, the context they
# are judged in did.
#
# NOT bumped for the pre-parser-reject gate (2026-11-12), and the reason is a measurement
# rather than caution. Opening `_sensor_decrypted_this` for `PRE_PARSER_REJECT` does make
# those rows classifiable, but re-running the classifier over the 399 unlabelled ones as
# they are stored recovers exactly 10 labels — the evidence for the rest sits in
# `full_payload`, which this pass does not read. An authoritative fleet pass over millions
# of rows to gain ten labels is not worth its risk; the rule for that is a targeted
# backfill of `metadata->>'event_type' = 'PRE_PARSER_REJECT'` plus `--mark-applied`.
LOGIC_VERSION = 2

_STATE_KEY = "classification_rules_fingerprint"


def rules_fingerprint() -> str:
    """Stable SHA-256 of the current classification rule surface."""
    from honeylens.classification import text_rules as t

    rules = sorted([a, n, rx.pattern, rx.flags] for a, n, rx in t._RULES)
    blob = json.dumps({"version": LOGIC_VERSION, "rules": rules}, sort_keys=True)
    return hashlib.sha256(blob.encode()).hexdigest()


def _ensure_state_table(conn) -> None:
    with conn.cursor() as cur:
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS classification_state (
                key        TEXT PRIMARY KEY,
                value      TEXT NOT NULL,
                updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
            )
            """
        )
    conn.commit()


def _get_stored(conn) -> str | None:
    with conn.cursor() as cur:
        cur.execute("SELECT value FROM classification_state WHERE key = %s", (_STATE_KEY,))
        row = cur.fetchone()
    return row[0] if row else None


def _store(conn, fingerprint: str) -> None:
    with conn.cursor() as cur:
        cur.execute(
            """
            INSERT INTO classification_state (key, value, updated_at)
            VALUES (%s, %s, now())
            ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()
            """,
            (_STATE_KEY, fingerprint),
        )
    conn.commit()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--force", action="store_true", help="backfill even if rules are unchanged")
    # E1: dry-run is the DEFAULT for this data-modifying scheduled job — a bare run (e.g. a human
    # testing it, or a timer that lost its flag) must write nothing. Writing is an explicit opt-in
    # (--apply), the same convention the migrator and the ICS simulator already follow. This is the
    # job whose first unattended run with the authoritative replace mode wiped decoy tags fleet-wide.
    parser.add_argument(
        "--apply", action="store_true", help="actually write (default: dry-run, writes nothing)"
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="report the decision, write nothing (now the default)",
    )
    parser.add_argument(
        "--check", action="store_true", help="print current vs stored fingerprint and exit"
    )
    # Record the current rule surface as already backfilled, WITHOUT reprocessing anything.
    #
    # The trigger here is a fingerprint, so any rule change arms the authoritative pass
    # below -- `reprocess_all` with `replace_patterns`, which drops pattern rows and clears
    # tags it no longer derives. That is right for a rule that was *tightened*, and wrong for
    # one that only adds: nothing stored can have become benign, so there is nothing to clear,
    # and a full reprocess of millions of rows would be cost and risk for no change.
    #
    # Legitimate exactly once per such change, and only after that change's own additive
    # backfill has run and been verified -- e.g. `honeylens-backfill-rule-profile
    # open-proxy-relay --apply` for the 2026-11-08 CONNECT rules, or `… wordpress-baits
    # --apply` for the CMS decoy's. It is a claim that the history already
    # agrees with the current rules, so whoever passes it owns that claim.
    parser.add_argument(
        "--mark-applied",
        action="store_true",
        help="store the current fingerprint without reprocessing (additive rule changes only)",
    )
    parser.add_argument("--limit", type=int, default=None, help="cap events reprocessed (testing)")
    parser.add_argument("--workers", type=int, default=0, help="backfill workers (0=auto)")
    parser.add_argument(
        "--lock-wait-minutes",
        type=int,
        default=240,
        help="how long to wait for another job that is rewriting the store before giving up "
        "(default: 240)",
    )
    args = parser.parse_args()
    # Dry-run unless the caller explicitly opted into writing; --dry-run still forces it too.
    dry_run = args.dry_run or not args.apply

    from honeylens.database import legacy_get_db

    current = rules_fingerprint()
    conn = legacy_get_db()
    try:
        _ensure_state_table(conn)
        stored = _get_stored(conn)
    finally:
        conn.close()

    changed = stored != current
    logger.info("rule fingerprint current=%s stored=%s", current[:12], (stored or "none")[:12])

    if args.check:
        print(f"current={current}\nstored={stored}\nchanged={changed}")
        return 0

    if args.mark_applied:
        if not changed:
            logger.info("fingerprint already stored — nothing to mark")
            return 0
        conn = legacy_get_db()
        try:
            _store(conn, current)
        finally:
            conn.close()
        logger.info(
            "marked %s as applied WITHOUT reprocessing; the next run will see no change",
            current[:12],
        )
        return 0

    if not changed and not args.force:
        logger.info("classification unchanged since last backfill — nothing to do")
        return 0

    reason = "forced" if (args.force and not changed) else "classification changed centrally"
    logger.info("backfill triggered (%s)%s", reason, " [dry-run]" if dry_run else "")

    if dry_run:
        return _reprocess(args, current, dry_run=True)

    # A writing run rewrites every event's pattern rows for hours. One at a time, and not
    # while retention is deleting events: see honeylens.db.joblock.
    from honeylens.db import maintenance_log
    from honeylens.db.joblock import store_writer

    with store_writer("auto-backfill", wait_seconds=args.lock_wait_minutes * 60) as (go, why):
        if why == "already-running":
            logger.warning("another reprocess is active; this one has nothing to do")
            return 0
        if not go:
            logger.error(
                "reprocess NOT started: the store was still held by another job after %d min. "
                "The fingerprint is not stored, so the next run retries.",
                args.lock_wait_minutes,
            )
            maintenance_log.record("auto-backfill", "skipped", current[:12], reason=why)
            return 1
        return _reprocess(args, current, dry_run=False)


def _reprocess(args: argparse.Namespace, current: str, *, dry_run: bool) -> int:
    import time

    from honeylens.database import legacy_get_db
    from honeylens.db import maintenance_log
    from honeylens.tools.backfill_attacks import BackfillConfig, backfill

    started = time.monotonic()
    lost_batches = backfill(
        BackfillConfig(
            reprocess_all=True,  # the fix may have tightened a rule; recheck every event
            replace_patterns=True,  # authoritative: drop stale pattern rows + clear now-benign tags
            dry_run=dry_run,
            limit=args.limit,
            workers=args.workers,
        )
    )
    if not dry_run:
        maintenance_log.record(
            "auto-backfill",
            "run",
            current[:12],
            lost_batches=lost_batches,
            seconds=round(time.monotonic() - started),
            fingerprint_stored=not lost_batches,
        )

    # A pass that lost a batch's patterns has not reprocessed the store under today's rules.
    # Stamping anyway makes the loss permanent: the trigger here is a fingerprint comparison,
    # so the next tick would see no change and never retry. Measured on `sensor-e` 2026-11-19 --
    # four failed writes, fingerprint stored, hole frozen in.
    if lost_batches:
        logger.error(
            "fingerprint NOT stored: %s batch(es) lost their patterns. The next run will "
            "retry this reprocess.",
            lost_batches,
        )
        return 1

    if not dry_run:
        conn = legacy_get_db()
        try:
            _store(conn, current)
        finally:
            conn.close()
        logger.info("stored fingerprint %s", current[:12])

    return 0


if __name__ == "__main__":
    sys.exit(main())
