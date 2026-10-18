#!/usr/bin/env python3
"""
backfill_attacks.py - Optimized Retroactive Attack Classification
===================================================================
High-performance backfill using:
- Multiprocessing (parallel workers)
- Connection pooling
- Cursor-based pagination (no slow OFFSET)
- Bulk COPY for pattern inserts
- Pre-filtering NULL/empty payloads
- Batch commits with minimal round-trips

Usage:
    python backfill_attacks.py                    # Process unclassified events
    python backfill_attacks.py --reprocess        # Reprocess ALL events
    python backfill_attacks.py --workers 8        # Use 8 parallel workers
    python backfill_attacks.py --batch-size 10000 # Larger batches
    python backfill_attacks.py --dry-run          # Test without writing

Performance: ~10,000-50,000 events/sec depending on hardware
"""

from __future__ import annotations

import argparse
import io
import logging
import multiprocessing as mp
import signal
import sys
import time
from concurrent.futures import ProcessPoolExecutor, as_completed
from dataclasses import dataclass

import psycopg2.extras
from psycopg2.pool import ThreadedConnectionPool

from honeylens.classification.text_rules import _ENCRYPTED_PROTOCOLS
from honeylens.database import legacy_get_db as _legacy_get_db
from honeylens.sanitise import strip_nul

# Setup logging
logging.basicConfig(
    level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s", datefmt="%H:%M:%S"
)
logger = logging.getLogger("backfill")

# Import config
try:
    from honeylens.config import DB_CONFIG
except ImportError:
    logger.error("Could not import DB_CONFIG from config.py")
    sys.exit(1)

# Import classifier - done per-worker to avoid pickling issues
_classifier = None


def _get_classifier():
    """Lazy load classifier (for multiprocessing).

    `classify_event_row`, not `classify_payload`. The wrapper's own docstring says it
    classifies "without event context": it calls `classify_event_row(payload=payload,
    protocol=None)` and passes no metadata, so `protocol` is unknown and `dst_port` is
    unknown. Every gate in the classifier reads one or the other -- `_ENCRYPTED_PROTOCOLS`,
    `_BINARY_PROTOCOLS`, `_ICS_PORTS`, `_HTTP_PORTS`, `_K8S_PORTS`, the MQTT, SMTP and ICS
    verdict guards -- so each ran blind on every backfill pass while the live ingest, which
    passes both, gated correctly.

    Measured 2026-11-04, the same bytes through both paths:

        ingest   (protocol="RDP", metadata={"dst_port": 3389}) -> []
        backfill (classify_payload(payload))                   -> ICS_ATTACK

    That gap is 70,772 of the fleet's 71,356 ICS_ATTACK pattern rows. The same family as
    Phase A's `repair_suricata_tags`, which mirrored `process_alert` instead of calling it
    and so had no `dst_port`: a second writer reaching the classifier by a shorter road.
    """
    global _classifier
    if _classifier is None:
        try:
            from honeylens.classification.attack_classifier import classify_event_row
            from honeylens.classification.scoring import classify_attack_summary, get_severity

            _classifier = (classify_event_row, classify_attack_summary, get_severity)
        except ImportError as exc:
            logger.error("Could not import classifier: %s", exc)
            sys.exit(1)
    return _classifier


def _context_for(metadata: object, dst_port: object) -> dict | None:
    """The metadata dict the classifier's port gates read.

    `dst_port` lives in `metadata` for a honeypot row and in the column for a Suricata or
    eBPF one, so the column fills the gap rather than overriding what the decoy recorded.
    """
    context = dict(metadata) if isinstance(metadata, dict) else {}
    if dst_port is not None and context.get("dst_port") is None:
        context["dst_port"] = dst_port
    return context or None


# =============================================================================
# Configuration
# =============================================================================


@dataclass
class BackfillConfig:
    """Backfill configuration."""

    batch_size: int = 10000  # Events per batch
    workers: int = 0  # 0 = auto (CPU count)
    reprocess_all: bool = False  # Reprocess already-classified events
    dry_run: bool = False  # Don't write to database
    limit: int | None = None  # Max events to process
    progress_interval: int = 50000  # Log progress every N events
    use_copy: bool = True  # Use COPY for pattern inserts (faster)
    include_severity: bool = True  # Include severity in patterns table
    # Reprocess authoritative: purge each batch's attack_patterns before re-inserting, and
    # NULL out attack_types for events that no longer match any rule. Without this a rule that
    # was tightened leaves stale pattern rows and a stale summary behind. Only meaningful with
    # reprocess_all.
    replace_patterns: bool = False


# =============================================================================
# Database Helpers
# =============================================================================

_pool: ThreadedConnectionPool | None = None


def get_pool() -> ThreadedConnectionPool:
    """Get or create connection pool."""
    global _pool
    if _pool is None:
        _pool = ThreadedConnectionPool(minconn=2, maxconn=20, **DB_CONFIG)
    return _pool


def get_connection():
    """Get connection from pool."""
    return get_pool().getconn()


def put_connection(conn):
    """Return connection to pool."""
    try:
        get_pool().putconn(conn)
    except Exception as _exc:  # silent: best effort connection pool return
        logging.getLogger(__name__).debug("ignored: %s", _exc)


def get_direct_connection():
    """Get direct connection (not from pool) for workers."""
    return _legacy_get_db()


# =============================================================================
# Optimized Event Fetching (Cursor-based pagination)
# =============================================================================


#: Sources the central text classifier must not reprocess.
#
# A Suricata row's ``payload`` is our own alert JSON, not attacker input, so text rules written
# for attacker input match the wrapper and not the traffic. Measured on sensor-a 2026-11-01: 9,213
# Suricata events carry central pattern rows, 6,699 of them ``Custom_Exploit`` and 853
# ``claude_oracle_database_reconnaissance`` -- all matches on our own JSON, none on anything the
# attacker sent. That JSON also contains the literal ``__proto__``, which is why a content search
# over ``payload`` hits every Suricata row.
#
# Reprocessing them is not merely useless, it is destructive: ``rebuild_attack_types`` replaces
# the label with the union of the event's attack_patterns, and a Suricata detection had no
# pattern row at all until migration 0012. That is how a pass erased 1,991,772 labels on sensor-a.
# With 0012 applied the labels have rows and would survive, but the false positives would stay,
# so the exclusion is the right place to draw the line either way.
_EXCLUDED_SOURCES = ("suricata",)

#: Bound into every query below. The filter itself is written out literally in each one rather
#: than interpolated: a templated WHERE clause is indistinguishable from an injected one to a
#: reader and to a scanner, and there are only six of them.
# A row whose `metadata` is NULL on an ENCRYPTED protocol cannot be re-derived at all, and the
# authoritative pass must not delete a label it cannot re-derive.
#
# `protocol='https'` takes the encrypted-protocol gate in `_classify_rules`, and
# `_sensor_decrypted_this` needs a method plus a path or a body out of the metadata to know the
# sensor terminated TLS itself. With no metadata the classifier sees nothing and returns nothing
# — so `--replace-patterns` would purge the batch's registry rows and re-insert none of them.
#
# Measured on four sensors 2026-11-05, before running the pass: every row with NULL metadata is
# on an encrypted protocol (the two counts are identical on all four), and they all come from the
# vendor decoys, whose ingests never wrote the column — `fortigate-honeypot/https`,
# `paloalto-honeypot/https`, `paloalto-captive-honeypot/https`, `paloalto-ssh-honeypot/ssh`.
# Registry-owned patterns hanging off them: sensor-a 25,076, sensor-f 23,204, prod 18,727, sensor-b 2,141
# — about 69,000 correct rows the pass would have deleted. Verified by value on sensor-f with the
# deployed code: 200 such rows fetched, 0 updates, 0 patterns.
#
# So they are not fetched, and because patterns are purged per batch by the ids the fetch
# returned, a row that is never fetched is never purged. This is B1's rule carried to its
# conclusion: a writer that re-derives a verdict must pass the ingest's context, and when the
# context is gone it must not pretend to re-derive it.
#
# The exclusion is deliberately narrow: a NULL metadata on a PLAINTEXT protocol is still
# re-derivable, because the text rules read the payload. Both halves are required.
#
# `protocol` is free text written by whichever decoy filled it, so every case variant is bound.
_ENCRYPTED_PROTOCOL_VALUES = sorted(
    {p for p in _ENCRYPTED_PROTOCOLS}
    | {p.lower() for p in _ENCRYPTED_PROTOCOLS}
    | {p.upper() for p in _ENCRYPTED_PROTOCOLS}
)

_SOURCE_PARAMS = {
    "excluded_sources": list(_EXCLUDED_SOURCES),
    "encrypted_protocols": list(_ENCRYPTED_PROTOCOL_VALUES),
}


def get_total_count(reprocess_all: bool = False) -> int:
    """Get total count of events to process."""
    conn = get_connection()
    try:
        cur = conn.cursor()
        if reprocess_all:
            cur.execute(
                """
                SELECT COUNT(*) FROM sensor_events
                WHERE payload IS NOT NULL AND payload != ''
                  AND COALESCE(source, '') <> ALL(%(excluded_sources)s)
                  AND NOT (metadata IS NULL AND protocol = ANY(%(encrypted_protocols)s))
            """,
                _SOURCE_PARAMS,
            )
            return cur.fetchone()[0]
        # For unclassified-only mode, the exact COUNT(*) times out on
        # large tables (>5M rows). Use the pg_class table-stats estimate
        # instead — it's a hint for progress reporting, not a hard
        # number that must be exact.
        try:
            cur.execute("SET LOCAL statement_timeout = '5s'")
            cur.execute(
                """
                SELECT COUNT(*) FROM sensor_events
                WHERE attack_types IS NULL
                  AND payload IS NOT NULL AND payload != ''
                  AND COALESCE(source, '') <> ALL(%(excluded_sources)s)
                  AND NOT (metadata IS NULL AND protocol = ANY(%(encrypted_protocols)s))
            """,
                _SOURCE_PARAMS,
            )
            return cur.fetchone()[0]
        except psycopg2.errors.QueryCanceled:
            conn.rollback()
            cur.execute("""
                SELECT GREATEST(reltuples::bigint, 0)
                FROM pg_class
                WHERE relname = 'sensor_events'
            """)
            row = cur.fetchone()
            return int(row[0]) if row else 0
    finally:
        put_connection(conn)


def fetch_event_batch_cursor(
    last_event_id: str | None, batch_size: int, reprocess_all: bool = False
) -> list[tuple[str, str, str | None, dict | None, int | None]]:
    """
    Fetch batch of events using cursor-based pagination.
    Much faster than OFFSET for large tables.

    Returns: List of (event_id, payload) tuples
    """
    conn = get_connection()
    try:
        cur = conn.cursor()

        params = dict(_SOURCE_PARAMS, batch_size=batch_size, last_event_id=last_event_id)
        if reprocess_all:
            if last_event_id:
                cur.execute(
                    """
                    SELECT event_id, payload, protocol, metadata, dst_port
                    FROM sensor_events
                    WHERE event_id > %(last_event_id)s
                      AND payload IS NOT NULL AND payload != ''
                      AND COALESCE(source, '') <> ALL(%(excluded_sources)s)
                  AND NOT (metadata IS NULL AND protocol = ANY(%(encrypted_protocols)s))
                    ORDER BY event_id
                    LIMIT %(batch_size)s
                """,
                    params,
                )
            else:
                cur.execute(
                    """
                    SELECT event_id, payload, protocol, metadata, dst_port
                    FROM sensor_events
                    WHERE payload IS NOT NULL AND payload != ''
                      AND COALESCE(source, '') <> ALL(%(excluded_sources)s)
                  AND NOT (metadata IS NULL AND protocol = ANY(%(encrypted_protocols)s))
                    ORDER BY event_id
                    LIMIT %(batch_size)s
                """,
                    params,
                )
        else:
            if last_event_id:
                cur.execute(
                    """
                    SELECT event_id, payload, protocol, metadata, dst_port
                    FROM sensor_events
                    WHERE event_id > %(last_event_id)s
                      AND attack_types IS NULL
                      AND payload IS NOT NULL AND payload != ''
                      AND COALESCE(source, '') <> ALL(%(excluded_sources)s)
                  AND NOT (metadata IS NULL AND protocol = ANY(%(encrypted_protocols)s))
                    ORDER BY event_id
                    LIMIT %(batch_size)s
                """,
                    params,
                )
            else:
                cur.execute(
                    """
                    SELECT event_id, payload, protocol, metadata, dst_port
                    FROM sensor_events
                    WHERE attack_types IS NULL
                      AND payload IS NOT NULL AND payload != ''
                      AND COALESCE(source, '') <> ALL(%(excluded_sources)s)
                  AND NOT (metadata IS NULL AND protocol = ANY(%(encrypted_protocols)s))
                    ORDER BY event_id
                    LIMIT %(batch_size)s
                """,
                    params,
                )

        return cur.fetchall()
    finally:
        put_connection(conn)


# =============================================================================
# Batch Classification (runs in worker process)
# =============================================================================


def classify_batch(
    events: list[tuple[str, str, str | None, dict | None, int | None]],
    include_severity: bool = True,
) -> tuple[list, list]:
    """
    Classify a batch of events, with the context the ingest had.

    Args:
        events: List of (event_id, payload, protocol, metadata, dst_port) rows, as
            `fetch_event_batch_cursor` returns them. A shorter row degrades to less
            context, which is how this function used to behave for every row.
        include_severity: Include severity in pattern records

    Returns:
        (updates, patterns) where:
        - updates: List of (attack_summary, event_id) for UPDATE
        - patterns: List of (event_id, attack_type, rule_name, matched_text, severity)
    """
    classify_event_row, classify_attack_summary, get_severity = _get_classifier()

    updates = []
    patterns = []

    for row in events:
        event_id, payload = row[0], row[1]
        if not payload:
            continue

        protocol = row[2] if len(row) > 2 else None
        context = _context_for(row[3] if len(row) > 3 else None, row[4] if len(row) > 4 else None)

        try:
            hits = classify_event_row(payload=payload, protocol=protocol, metadata=context)
            if not hits:
                continue

            attack_summary = classify_attack_summary(hits)
            if not attack_summary:
                continue

            updates.append((attack_summary, event_id))

            # Collect patterns
            for hit in hits:
                if len(hit) >= 3:
                    attack_type, rule_name, matched_text = hit[0], hit[1], hit[2]
                    severity = get_severity(attack_type, rule_name) if include_severity else None
                    patterns.append(
                        (
                            event_id,
                            attack_type,
                            rule_name,
                            (matched_text[:500] if matched_text else None),
                            severity,
                        )
                    )
        except Exception as e:
            # Log but continue
            logger.debug("Error classifying %s: %s", event_id, e)
            continue

    return updates, patterns


def worker_classify_batch(args):
    """Worker function for ProcessPoolExecutor."""
    events, include_severity = args
    return classify_batch(events, include_severity)


# =============================================================================
# Optimized Database Writes
# =============================================================================


def write_updates_batch(updates: list[tuple[str, str]], dry_run: bool = False) -> int:
    """Write attack_types updates using execute_batch."""
    if not updates or dry_run:
        return len(updates)

    conn = get_connection()
    try:
        cur = conn.cursor()
        psycopg2.extras.execute_batch(
            cur,
            "UPDATE sensor_events SET attack_types = %s WHERE event_id = %s",
            updates,
            page_size=1000,
        )
        conn.commit()
        return len(updates)
    except Exception as e:
        logger.error("Error writing updates: %s", e)
        conn.rollback()
        return 0
    finally:
        put_connection(conn)


def _scrub_pattern(p: tuple, has_severity: bool) -> tuple[str, str, str, str, str]:
    """Strip NUL (and the other control bytes) from every text field of one pattern.

    Attacker-controlled text reaches `matched_text` with real NUL bytes in it -- `%00` in a
    path arrives decoded. Postgres refuses the whole COPY stream on one such byte, and
    psycopg2 refuses the fallback INSERT client-side, so a single poisoned row used to cost
    its entire batch its evidence. Every ingest in this codebase already passes its text
    through `strip_nul`; this module is the one writer that did not. `strip_nul` leaves tab,
    newline and CR alone, so the COPY escaping below still has work to do.

    Scrubbed on every column, not just `matched_text`: a decoy-authored `attack_type` carrying
    a NUL would kill the batch just as dead.
    """
    return (
        strip_nul(p[0] or ""),
        strip_nul(p[1] or ""),
        strip_nul(p[2] or ""),
        strip_nul(p[3] or ""),
        strip_nul((p[4] or "medium") if has_severity else ""),
    )


def write_patterns_copy(
    patterns: list[tuple], dry_run: bool = False, has_severity: bool = True
) -> int:
    """
    Write patterns using COPY (much faster than INSERT).
    Falls back to execute_batch if COPY fails.
    """
    if not patterns or dry_run:
        return len(patterns)

    conn = get_connection()
    try:
        cur = conn.cursor()

        # Build COPY data
        buffer = io.StringIO()
        for p in patterns:
            event_id, attack_type, rule_name, matched_text, severity = _scrub_pattern(
                p, has_severity
            )
            # Escape the separators COPY reads structurally (strip_nul leaves these alone)
            matched_text = (
                matched_text.replace("\t", " ")
                .replace("\n", " ")
                .replace("\r", "")
                .replace("\\", "\\\\")
            )

            if has_severity:
                buffer.write(
                    f"{event_id}\t{attack_type}\t{rule_name}\t{matched_text}\t{severity}\n"
                )
            else:
                buffer.write(f"{event_id}\t{attack_type}\t{rule_name}\t{matched_text}\n")

        buffer.seek(0)

        # Try COPY
        try:
            if has_severity:
                cur.copy_from(
                    buffer,
                    "attack_patterns",
                    columns=("event_id", "attack_type", "rule_name", "matched_text", "severity"),
                    null="",
                )
            else:
                cur.copy_from(
                    buffer,
                    "attack_patterns",
                    columns=("event_id", "attack_type", "rule_name", "matched_text"),
                    null="",
                )
            conn.commit()
            return len(patterns)
        except psycopg2.errors.UniqueViolation:
            conn.rollback()
            # Fall back to execute_batch with ON CONFLICT
            return write_patterns_batch(patterns, dry_run, has_severity, conn)
        except Exception as e:
            conn.rollback()
            logger.warning("COPY failed, using batch insert: %s", e)
            return write_patterns_batch(patterns, dry_run, has_severity, conn)
    finally:
        put_connection(conn)


def _insert_patterns(cur, scrubbed: list[tuple], has_severity: bool) -> None:
    if has_severity:
        psycopg2.extras.execute_batch(
            cur,
            """
            INSERT INTO attack_patterns (event_id, attack_type, rule_name, matched_text, severity)
            VALUES (%s, %s, %s, %s, %s)
            ON CONFLICT DO NOTHING
            """,
            scrubbed,
            page_size=1000,
        )
    else:
        psycopg2.extras.execute_batch(
            cur,
            """
            INSERT INTO attack_patterns (event_id, attack_type, rule_name, matched_text)
            VALUES (%s, %s, %s, %s)
            ON CONFLICT DO NOTHING
            """,
            [(p[0], p[1], p[2], p[3]) for p in scrubbed],
            page_size=1000,
        )


def write_patterns_batch(
    patterns: list[tuple], dry_run: bool = False, has_severity: bool = True, conn=None
) -> int:
    """Write patterns using execute_batch with ON CONFLICT.

    An event deleted between the read and this write is not a lost batch. The retention job
    runs while a long reprocess is in flight, and one deleted event used to break the foreign
    key for the whole batch: the other events lost their freshly computed rows, the batch was
    reported lost, the fingerprint was not stored and the next night did it again. Measured on
    `sensor-b`, 2026-12-01 to 12-03: three nights, the failure each time within five minutes of
    the retention timer. On that error the rows of events that still exist are written and
    the rows of the deleted ones are dropped, which is what the delete meant."""
    if not patterns or dry_run:
        return len(patterns)

    should_close = conn is None
    if conn is None:
        conn = get_connection()

    try:
        cur = conn.cursor()
        # Same scrub as the COPY path: psycopg2 refuses a NUL in a string literal
        # client-side, which used to take the whole batch down with it.
        scrubbed = [_scrub_pattern(p, has_severity) for p in patterns]

        try:
            _insert_patterns(cur, scrubbed, has_severity)
        except psycopg2.errors.ForeignKeyViolation:
            conn.rollback()
            cur = conn.cursor()
            cur.execute(
                "SELECT event_id FROM sensor_events WHERE event_id = ANY(%s)",
                (sorted({p[0] for p in scrubbed}),),
            )
            alive = {r[0] for r in cur.fetchall()}
            kept = [p for p in scrubbed if p[0] in alive]
            logger.warning(
                "%s pattern rows belong to %s events deleted since they were read "
                "(retention); writing the other %s",
                len(scrubbed) - len(kept),
                len({p[0] for p in scrubbed} - alive),
                len(kept),
            )
            if kept:
                _insert_patterns(cur, kept, has_severity)

        conn.commit()
        return len(patterns)
    except Exception as e:
        logger.error("Error writing patterns: %s", e)
        conn.rollback()
        return 0
    finally:
        if should_close:
            put_connection(conn)


_CENTRAL_RULE_NAMES: frozenset[str] | None = None


def _central_rule_names() -> frozenset[str]:
    """Rule names the central text classifier produces — the only attack_patterns rows a
    reprocess owns. Honeypot decoys author their OWN rows at ingest (e.g. the ns-* tags),
    which the central classifier does not reproduce; those must be preserved on reprocess."""
    global _CENTRAL_RULE_NAMES
    if _CENTRAL_RULE_NAMES is None:
        from honeylens.b64_shape import VERDICT_FIRES, VERDICT_PADDING, VERDICT_SWEEP
        from honeylens.classification.text_rules import _RULES

        # The Base64 shape verdicts are central too: `classify_event_row` derives them from
        # the carrier records in metadata on every pass, and no decoy writes them. Left out
        # of this set they could be added and never withdrawn -- measured 2026-12-03, eleven
        # rows kept `java4shell_b64_malformed_length` (and the family label the rebuild read
        # from it) nine days after the classifier stopped producing it for them.
        _CENTRAL_RULE_NAMES = frozenset(n for _, n, _ in _RULES) | {
            VERDICT_FIRES,
            VERDICT_SWEEP,
            VERDICT_PADDING,
        }
    return _CENTRAL_RULE_NAMES


def delete_patterns_for_events(event_ids: list[str], dry_run: bool = False) -> int:
    """Delete only the CENTRAL classifier's rows for these events, so reprocess can re-insert
    them. Honeypot-authored detections (decoy ns-* tags, vendor-emulation CVE tags) are kept —
    deleting them would lose data the central classifier cannot regenerate."""
    if not event_ids or dry_run:
        return 0
    names = list(_central_rule_names())
    if not names:
        return 0
    conn = get_connection()
    try:
        cur = conn.cursor()
        cur.execute(
            "DELETE FROM attack_patterns WHERE event_id = ANY(%s) AND rule_name = ANY(%s) "
            "AND (attack_type IS NULL OR attack_type NOT LIKE 'ns-%%')",
            (list(event_ids), names),
        )
        conn.commit()
        return cur.rowcount
    except Exception as e:
        logger.error("Error deleting patterns: %s", e)
        conn.rollback()
        return 0
    finally:
        put_connection(conn)


def rebuild_attack_types(event_ids: list[str], dry_run: bool = False) -> int:
    """Set each event's attack_types summary to the union of its *remaining* attack_patterns
    (honeypot-authored plus the freshly re-inserted central ones), or NULL when it has none.
    Replaces the old 'NULL when the central classifier found nothing', which erased the
    decoys' own tags.

    Returns the number of rows updated, or -1 when the statement failed: the caller has to
    tell "nothing to update" from "the database refused", because the second leaves labels
    that no longer match their pattern rows."""
    if not event_ids or dry_run:
        return 0
    conn = get_connection()
    try:
        cur = conn.cursor()
        cur.execute(
            """
            UPDATE sensor_events e SET attack_types = sub.types
            FROM (
                SELECT ev.event_id,
                       NULLIF(string_agg(DISTINCT ap.attack_type::text COLLATE "C", ','
                                         ORDER BY ap.attack_type::text COLLATE "C"), '')
                           AS types
                FROM unnest(%s::text[]) AS ev(event_id)
                LEFT JOIN attack_patterns ap ON ap.event_id = ev.event_id
                GROUP BY ev.event_id
            ) sub
            WHERE e.event_id = sub.event_id
            """,
            (list(event_ids),),
        )
        conn.commit()
        return cur.rowcount
    except Exception as e:
        logger.error("Error rebuilding attack_types: %s", e)
        conn.rollback()
        return -1
    finally:
        put_connection(conn)


def write_patterns_authoritative(
    batch_ids: list[str],
    patterns: list[tuple],
    config: BackfillConfig,
    has_severity: bool,
    has_patterns: bool,
) -> bool:
    """The authoritative write for one batch: drop the central rows, re-insert them, rebuild
    each summary. Returns whether the evidence actually reached the database.

    A failed pattern write must NOT be followed by `rebuild_attack_types`. That rebuild derives
    `attack_types` from the patterns *present*, so after a lost write "present" is empty and it
    writes NULL over labels that were correct -- for every event in the batch, including the
    ones whose own text never had anything wrong with it. Measured on `sensor-e` 2026-11-19: one
    NUL byte per batch, up to `--batch-size` events blanked per occurrence, and the run still
    printed `Backfill complete`.

    Leaving the stale summary in place is the lesser wrong of the two available: the summary
    then has no pattern rows behind it, which the caller reports as a lost batch so the rules
    fingerprint is not stamped and the next pass redoes the work. Silently blanking the label
    is unrecoverable -- nothing afterwards knows the row was ever an attack.
    """
    if has_patterns:
        delete_patterns_for_events(batch_ids)
        if patterns:
            if config.use_copy:
                written = write_patterns_copy(patterns, has_severity=has_severity)
            else:
                written = write_patterns_batch(patterns, has_severity=has_severity)
            if not written:
                logger.error(
                    "pattern write lost %s patterns for %s events - NOT rebuilding their "
                    "attack_types (a rebuild without evidence would blank correct labels)",
                    len(patterns),
                    len(batch_ids),
                )
                return False
    if rebuild_attack_types(batch_ids) < 0:
        # The pattern rows are new and the summary is the old one. Reported as a lost batch
        # so the rules fingerprint is not stamped over the disagreement (2026-11-30: it was,
        # on six sensors).
        logger.error(
            "attack_types rebuild failed for %s events - their labels no longer match "
            "their pattern rows",
            len(batch_ids),
        )
        return False
    return True


# =============================================================================
# Check Schema
# =============================================================================


def check_schema() -> tuple[bool, bool]:
    """
    Check database schema.
    Returns: (has_patterns_table, has_severity_column)
    """
    conn = get_connection()
    try:
        cur = conn.cursor()

        # Check attack_patterns table
        cur.execute("""
            SELECT EXISTS (
                SELECT 1 FROM information_schema.tables
                WHERE table_name = 'attack_patterns'
            )
        """)
        has_patterns = cur.fetchone()[0]

        # Check severity column
        has_severity = False
        if has_patterns:
            cur.execute("""
                SELECT EXISTS (
                    SELECT 1 FROM information_schema.columns
                    WHERE table_name = 'attack_patterns' AND column_name = 'severity'
                )
            """)
            has_severity = cur.fetchone()[0]

        return has_patterns, has_severity
    finally:
        put_connection(conn)


# =============================================================================
# Main Backfill Logic
# =============================================================================


def _log_lost_batches(lost_batches: int) -> None:
    """A run that lost a batch must not read as a clean run.

    The `sensor-e` pass of 2026-11-19 logged `Backfill complete`, `Attacks: 16,838 (44.5%)` and
    `Patterns: 43747` over work that four failed writes had thrown away -- the only trace was
    two lines of WARNING/ERROR 17 minutes earlier in the same journal.
    """
    if lost_batches:
        logger.error(
            "  LOST BATCHES: %s - their patterns were not written. Their attack_types were "
            "left untouched rather than blanked, and the rules fingerprint is NOT recorded, "
            "so the next pass redoes this work.",
            lost_batches,
        )


def backfill_sequential(config: BackfillConfig) -> int:
    """Single-threaded backfill (for debugging or small datasets)."""

    has_patterns, has_severity = check_schema()
    total = get_total_count(config.reprocess_all)

    if config.limit:
        total = min(total, config.limit)

    if total == 0:
        logger.info("No events to process")
        return 0

    logger.info("Processing %s events (sequential mode)", total)
    if not has_patterns:
        logger.warning("attack_patterns table not found - skipping pattern inserts")

    start_time = time.time()
    processed = 0
    total_attacks = 0
    total_patterns = 0
    lost_batches = 0
    last_event_id = None
    last_progress = 0

    while processed < total:
        # Fetch batch
        events = fetch_event_batch_cursor(last_event_id, config.batch_size, config.reprocess_all)

        if not events:
            break

        last_event_id = events[-1][0]

        # Classify
        updates, patterns = classify_batch(events, has_severity)

        # Write
        if not config.dry_run:
            batch_ids = [e[0] for e in events]
            if config.replace_patterns:
                # Authoritative reprocess: drop only the central classifier's own rows,
                # re-insert them, then rebuild each summary from the union of what remains
                # (so honeypot-authored ns-* tags survive).
                if not write_patterns_authoritative(
                    batch_ids, patterns, config, has_severity, has_patterns
                ):
                    lost_batches += 1
            else:
                write_updates_batch(updates)
                if has_patterns and patterns:
                    if config.use_copy:
                        written = write_patterns_copy(patterns, has_severity=has_severity)
                    else:
                        written = write_patterns_batch(patterns, has_severity=has_severity)
                    if not written:
                        # attack_types was just written without the evidence behind it.
                        lost_batches += 1
                        logger.error("pattern write lost %s patterns", len(patterns))

        processed += len(events)
        total_attacks += len(updates)
        total_patterns += len(patterns)

        # Progress
        if processed - last_progress >= config.progress_interval:
            elapsed = time.time() - start_time
            rate = processed / elapsed if elapsed > 0 else 0
            pct = 100 * processed / total
            eta = (total - processed) / rate if rate > 0 else 0
            logger.info(
                "Progress: %s/%s (%s%%) | %s attacks | %s/sec | ETA: %ss",
                f"{processed:,}",
                f"{total:,}",
                f"{pct:.1f}",
                total_attacks,
                f"{rate:.0f}",
                f"{eta:.0f}",
            )
            last_progress = processed

        if config.limit and processed >= config.limit:
            break

    # Final stats
    elapsed = time.time() - start_time
    rate = processed / elapsed if elapsed > 0 else 0
    logger.info("=" * 60)
    logger.info("Backfill complete%s", " (dry run)" if config.dry_run else "")
    logger.info("  Events: %s", processed)
    if processed:
        logger.info(
            "  Attacks: %s (%s%%)", f"{total_attacks:,}", f"{100 * total_attacks / processed:.1f}"
        )
    else:
        logger.info("  Attacks: 0")
    logger.info("  Patterns: %s", total_patterns)
    _log_lost_batches(lost_batches)
    logger.info("  Time: %ss | Rate: %s/sec", elapsed, rate)
    return lost_batches


def backfill_parallel(config: BackfillConfig) -> int:
    """
    Multi-process parallel backfill for maximum performance.
    """

    has_patterns, has_severity = check_schema()
    total = get_total_count(config.reprocess_all)

    if config.limit:
        total = min(total, config.limit)

    if total == 0:
        logger.info("No events to process")
        return 0

    # Auto-detect workers
    workers = config.workers if config.workers > 0 else max(1, mp.cpu_count() - 1)

    logger.info("Processing %s events with %s workers", total, workers)
    if not has_patterns:
        logger.warning("attack_patterns table not found - skipping pattern inserts")

    start_time = time.time()
    processed = 0
    total_attacks = 0
    total_patterns = 0
    lost_batches = 0
    last_event_id = None
    last_progress = 0

    # Pre-fetch batches for parallel processing
    fetch_batch_size = config.batch_size
    process_batch_size = max(1000, config.batch_size // workers)

    with ProcessPoolExecutor(max_workers=workers) as executor:
        while processed < total:
            # Fetch a larger batch to split among workers
            events = fetch_event_batch_cursor(last_event_id, fetch_batch_size, config.reprocess_all)

            if not events:
                break

            last_event_id = events[-1][0]

            # Split into chunks for parallel processing
            chunks = []
            for i in range(0, len(events), process_batch_size):
                chunk = events[i : i + process_batch_size]
                chunks.append((chunk, has_severity))

            # Process in parallel
            all_updates = []
            all_patterns = []

            futures = [executor.submit(worker_classify_batch, chunk) for chunk in chunks]

            for future in as_completed(futures):
                try:
                    updates, patterns = future.result()
                    all_updates.extend(updates)
                    all_patterns.extend(patterns)
                except Exception as e:
                    logger.error("Worker error: %s", e)

            # Write results
            if not config.dry_run:
                batch_ids = [e[0] for e in events]
                if config.replace_patterns:
                    if not write_patterns_authoritative(
                        batch_ids, all_patterns, config, has_severity, has_patterns
                    ):
                        lost_batches += 1
                else:
                    write_updates_batch(all_updates)
                    if has_patterns and all_patterns:
                        if config.use_copy:
                            written = write_patterns_copy(all_patterns, has_severity=has_severity)
                        else:
                            written = write_patterns_batch(all_patterns, has_severity=has_severity)
                        if not written:
                            lost_batches += 1
                            logger.error("pattern write lost %s patterns", len(all_patterns))

            processed += len(events)
            total_attacks += len(all_updates)
            total_patterns += len(all_patterns)

            # Progress
            if processed - last_progress >= config.progress_interval:
                elapsed = time.time() - start_time
                rate = processed / elapsed if elapsed > 0 else 0
                pct = 100 * processed / total
                eta = (total - processed) / rate if rate > 0 else 0
                logger.info(
                    "Progress: %s/%s (%s%%) | %s attacks | %s/sec | ETA: %ss",
                    f"{processed:,}",
                    f"{total:,}",
                    f"{pct:.1f}",
                    total_attacks,
                    f"{rate:.0f}",
                    f"{eta:.0f}",
                )
                last_progress = processed

            if config.limit and processed >= config.limit:
                break

    # Final stats
    elapsed = time.time() - start_time
    rate = processed / elapsed if elapsed > 0 else 0
    logger.info("=" * 60)
    logger.info("Backfill complete%s", " (dry run)" if config.dry_run else "")
    logger.info("  Events: %s", processed)
    if processed:
        logger.info(
            "  Attacks: %s (%s%%)", f"{total_attacks:,}", f"{100 * total_attacks / processed:.1f}"
        )
    else:
        logger.info("  Attacks: 0")
    logger.info("  Patterns: %s", total_patterns)
    _log_lost_batches(lost_batches)
    logger.info("  Time: %ss | Rate: %s/sec", elapsed, rate)
    logger.info("  Workers: %s", workers)
    return lost_batches


def record_fingerprint_if_authoritative(config: BackfillConfig, lost_batches: int = 0) -> bool:
    """Record which central rules the whole store has now been reprocessed under.

    `auto_backfill` reprocesses everything when today's rule fingerprint differs from the one in
    `classification_state` -- and until now only `auto_backfill` ever wrote that row. So a
    hand-run authoritative pass left the fingerprint stale and the next timer tick did the whole
    job again: measured 2026-11-05 on all six sensors right after the Phase Z pass, every one of
    them still reported `would_reprocess`, which on `sensor-a` is 7.7M events and 1.9 hours of
    duplicate work.

    Whoever reprocesses the whole store under the central rules has to record which rules those
    were -- the same contract as "whoever writes `attack_types` writes `attack_patterns`".

    Only a full authoritative pass qualifies. A dry run wrote nothing, and a `--limit`ed one
    covered part of the store; stamping either would suppress the reprocess that store still
    needs. Returns whether the fingerprint was recorded.
    """
    if config.dry_run or not config.replace_patterns or config.limit:
        return False
    if lost_batches:
        # A pass that threw away evidence has not reprocessed the store under today's rules.
        # Stamping anyway is what froze the 2026-11-19 hole in: the next tick saw no rule
        # change, decided there was nothing to do, and never retried the lost batches.
        logger.error(
            "NOT recording the rules fingerprint: %s batch(es) lost their patterns. "
            "Re-run this pass once the cause is fixed.",
            lost_batches,
        )
        return False

    from honeylens.database import legacy_get_db
    from honeylens.tools.auto_backfill import _ensure_state_table, _store, rules_fingerprint

    fingerprint = rules_fingerprint()
    conn = legacy_get_db()
    try:
        _ensure_state_table(conn)
        _store(conn, fingerprint)
    finally:
        conn.close()
    logger.info("  Rules fingerprint recorded: %s", fingerprint[:12])
    return True


def backfill(config: BackfillConfig) -> int:
    """Run backfill with optimal strategy. Returns the number of batches whose patterns were
    lost -- zero means every classification this pass made reached the database."""

    total = get_total_count(config.reprocess_all)

    if config.limit:
        total = min(total, config.limit)

    # Use parallel for large datasets, sequential for small
    if total > 50000 and config.workers != 1:
        return backfill_parallel(config)
    return backfill_sequential(config)


# =============================================================================
# CLI
# =============================================================================


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Optimized attack classification backfill",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
    %(prog)s                        # Process unclassified events
    %(prog)s --reprocess            # Reprocess ALL events
    %(prog)s --workers 8            # Use 8 parallel workers
    %(prog)s --batch-size 20000     # Larger batches
    %(prog)s --dry-run              # Test without writing
    %(prog)s --sequential           # Force single-threaded mode
        """,
    )

    parser.add_argument(
        "--reprocess",
        "-r",
        action="store_true",
        help="Reprocess all events (including already classified)",
    )
    parser.add_argument(
        "--dry-run", "-n", action="store_true", help="Test mode - don't write to database"
    )
    parser.add_argument("--limit", "-l", type=int, default=None, help="Maximum events to process")
    parser.add_argument(
        "--batch-size", "-b", type=int, default=10000, help="Events per batch (default: 10000)"
    )
    parser.add_argument(
        "--workers",
        "-w",
        type=int,
        default=0,
        help="Number of parallel workers (0=auto, 1=sequential)",
    )
    parser.add_argument(
        "--sequential", "-s", action="store_true", help="Force single-threaded mode"
    )
    parser.add_argument(
        "--no-copy",
        action="store_true",
        help="Don't use COPY for pattern inserts (slower but safer)",
    )
    parser.add_argument(
        "--replace-patterns",
        action="store_true",
        help="Authoritative reprocess: purge each batch's attack_patterns before re-inserting "
        "and NULL attack_types for events that no longer match (implies --reprocess)",
    )
    parser.add_argument(
        "--progress-interval",
        "-p",
        type=int,
        default=50000,
        help="Log progress every N events (default: 50000)",
    )

    args = parser.parse_args()

    config = BackfillConfig(
        batch_size=args.batch_size,
        workers=1 if args.sequential else args.workers,
        reprocess_all=args.reprocess or args.replace_patterns,  # replace implies reprocess
        dry_run=args.dry_run,
        limit=args.limit,
        progress_interval=args.progress_interval,
        use_copy=not args.no_copy,
        replace_patterns=args.replace_patterns,
    )

    # Handle Ctrl+C gracefully
    def signal_handler(sig, frame):
        logger.info("\nInterrupted - finishing current batch...")
        sys.exit(0)

    signal.signal(signal.SIGINT, signal_handler)

    try:
        lost_batches = backfill(config)
    except KeyboardInterrupt:
        # An interrupted pass covered part of the store, so it must not claim the store was
        # reprocessed under today's rules.
        logger.info("Interrupted")
        return 1
    except Exception as e:
        logger.error("Fatal error: %s", e)
        raise

    record_fingerprint_if_authoritative(config, lost_batches=lost_batches)
    # Non-zero when evidence was thrown away, so a timer or a wrapper can see it.
    return 1 if lost_batches else 0


if __name__ == "__main__":
    sys.exit(main())
