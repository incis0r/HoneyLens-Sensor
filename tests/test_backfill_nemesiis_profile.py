"""The targeted additive backfill profile for NemesIIS (CVE-2026-142748).

cd59c7a shipped the classifier rule; this profile lets `backfill_rule_profile`
carry the label over the stored window without an authoritative fleet pass.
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


def test_nemesiis_profile_registered():
    assert "nemesiis" in b.PROFILES
    assert b.PROFILES["nemesiis"].rules == frozenset({"nemesiis_directive_breakout"})


def test_profile_rule_exists_and_tags_the_nemesiis_types():
    names = _names_by_type()
    assert "nemesiis_directive_breakout" in names
    # Only the CVE type: the classifier dedups by rule name, so the rule carries one attack type.
    assert names["nemesiis_directive_breakout"] == {"CVE_2026_142748"}


def test_slice_args_present_for_path_and_query():
    args = b._SLICE_ARGS.get("nemesiis")
    assert isinstance(args, list) and len(args) == 2  # path ILIKE ANY + query ILIKE ANY


def test_shapes_find_a_real_payload_and_spare_a_benign_one():
    path_shapes = b._SLICE_ARGS["nemesiis"][0]

    def ilike_any(s: str, pats: list[str]) -> bool:
        s = s.lower()
        return any(fnmatch.fnmatch(s, p.replace("%", "*").lower()) for p in pats)

    real = '/(X(A))/:",1) #If P=0 End Sub Shared Sub New Dim r=HttpContext.Current.Response'
    post = '/_layouts/15/A",1) #If P=0 Call New Microsoft.CSharp.CSharpCodeProvider().CompileAssemblyFromSource'
    benign = "/wp-login.php?redirect_to=/wp-admin/"
    assert ilike_any(real, path_shapes)
    assert ilike_any(post, path_shapes)
    assert not ilike_any(benign, path_shapes)
