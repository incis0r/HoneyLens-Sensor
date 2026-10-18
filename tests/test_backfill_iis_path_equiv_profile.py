"""The targeted additive backfill profile for the IIS path-equivalence attempt rule.

47b13a4 shipped the classifier rule (iis_path_equivalence -> IIS_PATH_EQUIV_ATTEMPT); this
profile lets `backfill_rule_profile` carry the verdict over the stored window without an
authoritative fleet pass. Measured 2026-12-11: 84 external overlong-UTF8 events in retention
across sensor-a/sensor-b/sensor-c/sensor-e/sensor-f/sensor-h (195.164.49.74/.71 hammering
`/%c0%ae%c0%ae/.../etc/passwd`, `/..%c0%af.env`), all carrying LFI/SENSITIVE_FILE but no
canonicalisation verdict.

The slice predicate is a loose ILIKE SUPERSET -- literal `%` acts as a wildcard, so `%c0%ae%`
matches any `c0...ae` -- and the `iis_path_equivalence` rule decides what each candidate actually
is, exactly as the other profiles do.
"""

from __future__ import annotations

import fnmatch

from honeylens.classification import text_rules as t
from honeylens.tools import backfill_rule_profile as b


def _names_by_type() -> dict[str, set[str]]:
    out: dict[str, set[str]] = {}
    for name, rule in [(n, a) for a, n, _p in t._RULES]:
        out.setdefault(name, set()).add(rule)
    return out


def test_profile_registered():
    assert "iis-path-equiv" in b.PROFILES
    assert b.PROFILES["iis-path-equiv"].rules == frozenset({"iis_path_equivalence"})
    assert b.PROFILES["iis-path-equiv"].slice_sql is b._BY_PATH


def test_profile_rule_exists_and_tags_the_attempt_type():
    names = _names_by_type()
    assert "iis_path_equivalence" in names
    # One attack type: the classifier dedups by rule name.
    assert names["iis_path_equivalence"] == {"IIS_PATH_EQUIV_ATTEMPT"}


def test_slice_args_present_for_path_and_query():
    args = b._SLICE_ARGS.get("iis-path-equiv")
    assert isinstance(args, list) and len(args) == 2  # path ILIKE ANY + query ILIKE ANY


def test_shapes_find_real_itw_paths_and_spare_benign():
    path_shapes = b._SLICE_ARGS["iis-path-equiv"][0]

    def ilike_any(s: str, pats: list[str]) -> bool:
        s = s.lower()
        return any(fnmatch.fnmatch(s, p.replace("%", "*").lower()) for p in pats)

    # Real captures (fleet, retention to 2026-12-11)
    assert ilike_any("/..%c0%af.env", path_shapes)
    assert ilike_any("/%c0%ae%c0%ae/%c0%ae%c0%ae/etc/passwd", path_shapes)
    assert ilike_any("/..%c1%9c.env", path_shapes)
    assert ilike_any("/x/secret.aspx::$DATA", path_shapes)
    # Benign paths the superset must not drag in
    assert not ilike_any("/wp-login.php?redirect_to=/wp-admin/", path_shapes)
    assert not ilike_any("/api/v1/accounts?page=0", path_shapes)
