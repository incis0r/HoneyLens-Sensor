"""`attack_types` has one spelling per label set, whoever writes it.

Measured on 2026-11-27, with no reprocess in the day: four orders of one four-label set on
one sensor, 1,098 of 1,124 multi-label NetScaler rows unsorted, vendor pairs stored in the
decoy's order, and the reprocess sorting under the database's collation — where a lower-case
label precedes an upper-case one and in Python follows it. The order is code point: `sorted()`
in Python, `COLLATE "C"` in SQL.
"""

from __future__ import annotations

from pathlib import Path

from honeylens.classification.scoring import canonical_labels, classify_attack_summary

SRC = Path(__file__).resolve().parents[1] / "src" / "honeylens"


def test_the_order_is_code_point_so_upper_case_precedes_lower():
    assert canonical_labels(["h2c_upgrade_recon", "WORDPRESS_RECON"]) == (
        "WORDPRESS_RECON,h2c_upgrade_recon"
    )


def test_every_arrival_order_of_one_set_is_one_string():
    labels = ["SCANNER", "CVE_2025_55182", "RCE", "C2"]
    spellings = {
        canonical_labels(labels),
        canonical_labels(reversed(labels)),
        canonical_labels([*labels, "RCE"]),
    }
    assert spellings == {"C2,CVE_2025_55182,RCE,SCANNER"}


def test_a_label_that_is_itself_a_list_is_split():
    # hp_nginx hands its verdict over as one comma-joined string.
    assert canonical_labels(["RCE,LFI", "CREDENTIAL"]) == "CREDENTIAL,LFI,RCE"


def test_nothing_is_none_not_an_empty_string():
    assert canonical_labels([]) is None
    assert canonical_labels([None, "", " "]) is None


def test_the_classifier_summary_is_canonical():
    hits = [("XSS", "r1", "x"), ("LFI", "r2", "y"), ("XSS", "r3", "z")]
    assert classify_attack_summary(hits) == "LFI,XSS"


def test_sql_that_builds_the_column_sorts_by_code_point():
    # Every statement that aggregates labels into `attack_types` has to name the collation,
    # or it sorts under the database's and disagrees with the ingest.
    offenders = []
    for path in SRC.rglob("*.py"):
        text = path.read_text()
        for chunk in text.split("string_agg(")[1:]:
            call = chunk[:200]
            if "attack_type" in call.split(")")[0] + call and "ORDER BY" in call:
                if 'COLLATE "C"' not in call:
                    offenders.append(f"{path.relative_to(SRC)}: {call[:70]!r}")
    assert offenders == []


def test_the_targeted_backfill_merges_a_label_instead_of_appending_it():
    from honeylens.tools.backfill_rule_profile import _UPDATE_TYPES_SQL

    assert 'COLLATE "C"' in _UPDATE_TYPES_SQL
    assert "|| ','" not in _UPDATE_TYPES_SQL
    assert _UPDATE_TYPES_SQL.count("%s") == 3


def test_the_reprocess_and_the_ingest_build_the_same_classifier_context():
    from honeylens.ingest.colabel import classifier_context
    from honeylens.tools.backfill_attacks import _context_for

    for metadata, port in [({"a": 1}, 443), ({"dst_port": 80}, 443), (None, 22), (None, None)]:
        assert classifier_context(metadata, port) == _context_for(metadata, port)


def test_a_distinct_aggregate_orders_by_the_expression_it_aggregates():
    """PostgreSQL refuses `agg(DISTINCT x ORDER BY y)` unless `y` is exactly `x`, and
    `x COLLATE "C"` is not `x`. The first night this SQL ran (2026-11-30) every batch of the
    reprocess on seven sensors failed with "in an aggregate with DISTINCT, ORDER BY
    expressions must appear in argument list": pattern rows rewritten, no label rebuilt.
    The corrected form was run on PostgreSQL before this test was written."""
    import re

    shape = re.compile(
        r"string_agg\(\s*DISTINCT\s+(?P<arg>.+?),\s*','\s*ORDER BY\s+(?P<order>.+?)\)",
        re.IGNORECASE | re.DOTALL,
    )
    found = 0
    for path in sorted(SRC.rglob("*.py")):
        for m in shape.finditer(path.read_text()):
            found += 1
            arg, order = (" ".join(m[g].split()) for g in ("arg", "order"))
            assert arg == order, (path.name, arg, order)
            # `attack_patterns.attack_type` is `character varying`, and `string_agg` takes
            # `text`: without the cast PostgreSQL wraps the argument in one, the ORDER BY
            # expression stays `varchar`, and the two are no longer the same expression. The
            # first correction (7e7cf18) was checked on a `text` literal and failed on the
            # column, on the first sensor the repair was tried on.
            assert "::text" in arg, (path.name, arg)
    assert found >= 3  # the reprocess rebuild and the two clean-up tools
