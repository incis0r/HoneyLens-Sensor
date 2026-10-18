"""The classifier's labels beside a decoy's own, for every ingest that writes a verdict.

The generic honeypot ingest has added them since 2026-11-25. The two vendor ingests did not:
measured on 2026-11-27, 0 of 155,553 PAN-OS rows and 0 of 4,346 FortiGate rows written in a
day carried a classifier label, while a reprocess would have given the same rows one. So a
vendor row read `FORTI_CRED` or `CREDENTIAL,FORTI_CRED` depending on whether a reprocess had
passed over it — two spellings of one verdict, and 2,074 logins on one sensor without
`CREDENTIAL`.

This module is what all three writers share, so that the row an ingest writes is the row a
reprocess would leave: the same call into the classifier, with the same context, and the
summary in the one canonical order (`scoring.canonical_labels`).
"""

from __future__ import annotations

import logging
from collections.abc import Iterable

from honeylens.classification.attack_classifier import classify_event_row
from honeylens.classification.scoring import canonical_labels, get_severity
from honeylens.sanitise import strip_nul

logger = logging.getLogger(__name__)

# (attack_type, rule_name, matched_text, severity) — one `attack_patterns` row.
CentralRow = tuple[str, str, str | None, str]


def classifier_context(metadata: object, dst_port: object) -> dict | None:
    """The metadata dict the classifier's port gates read.

    `dst_port` lives in `metadata` for a honeypot row and in the column for a Suricata, eBPF
    or vendor-decoy one, so the column fills the gap rather than overriding what the decoy
    recorded. The reprocess builds its context with this function; an ingest that wants to
    write what the reprocess would write has to use it too.
    """
    context = dict(metadata) if isinstance(metadata, dict) else {}
    if dst_port is not None and context.get("dst_port") is None:
        context["dst_port"] = dst_port
    return context or None


def central_rows(
    payload: str | None,
    protocol: str | None,
    metadata: object,
    dst_port: object,
    own: Iterable[tuple[str, str]] = (),
) -> list[CentralRow]:
    """The classifier's hits on a row a decoy has already given a verdict.

    `own` is the decoy's `(attack_type, rule_name)` pairs; a hit that repeats one of them is
    dropped, so the decoy's row keeps its own severity and confidence. A classifier failure
    returns nothing: the decoy's verdict is stored alone, as it was before this existed.
    """
    try:
        hits = classify_event_row(
            payload=payload, protocol=protocol, metadata=classifier_context(metadata, dst_port)
        )
    except Exception as exc:
        logger.warning("attack classifier failed, decoy verdict stored alone: %s", exc)
        return []
    seen = set(own)
    rows: list[CentralRow] = []
    for atype, rule, matched in hits:
        if (atype, rule) in seen:
            continue
        seen.add((atype, rule))
        rows.append(
            (
                strip_nul(atype),
                strip_nul(rule),
                strip_nul(matched[:500]) if matched else None,
                (get_severity(atype, rule) or "medium").upper(),
            )
        )
    return rows


def summary(own_types: Iterable[str], rows: Iterable[CentralRow]) -> str | None:
    """`attack_types` for the row: the decoy's labels and the classifier's, canonically."""
    return canonical_labels([*own_types, *(r[0] for r in rows)])
