"""IIS path-equivalence / access-restriction bypass (the CVE-2026-105519 class).

The anomaly that generalises to the perimeter is a *canonicalisation token* that no
conforming client ever emits, independent of the target path:

  * overlong UTF-8 encodings of ``.`` / ``/`` / ``\\`` -- invalid per RFC 3629, so FP ~ 0;
    the classic IIS Unicode-traversal bytes (Nimda ``%c0%af``), seen in the wild.
  * NTFS alternate-data-stream tokens (``::$DATA``, ``::$INDEX_ALLOCATION``) -- an IIS
    source-disclosure / ACL-bypass trick that practically never appears in a legit URL.

Measured 2026-12-11: two external sources on the sensor-b netscaler decoy hunting ``.env`` with
``/..%c0%af.env`` / ``/..%c1%9c.env`` / ``/%c0%ae%c0%ae%c0%af.env`` (93.152.209.6, 45.156.87.20)
over 7 days -- real ITW overlong traversal. The existing ``lfi_encoded_traversal`` rule keys on
the overlong *dot* only (``%c0%ae``) and labels it generic ``LFI``; the overlong *slash*
``%c0%af`` fell through to ``SENSITIVE_FILE`` (the ``.env``) with no canonicalisation verdict at
all. This rule carries the full trunk and a verdict of its own.

Deliberately NOT matched, because they are artefacts of our own PatchWatch scanner, not of an
attack anyone runs against the perimeter: the ``PatchWatch-HP/CVE-2026-105519`` UA, the
``/pw-nonexistent-*`` baseline-404 calibration, the literal ``protected``/``secret.aspx`` names
and their ``PROTEC~1`` 8.3 derivation, and the *truncated* overlong fragments (``%c0`` or
``%e0%80`` with no completing continuation byte) the sweep enumerates but which bypass nothing.
Plain ``../`` and ``%2e`` dot-segments stay with LFI -- noisier, upstream-normalised, not ours.

This is an ATTEMPT-level verdict: a honeypot captures only the request side (no response
status), so it cannot confirm the restriction was actually bypassed -- it names the try.
"""

from __future__ import annotations

import honeylens.classification.text_rules as tr
from honeylens.classification.scoring import ATTACK_TYPE_SEVERITY

ATYPE = "IIS_PATH_EQUIV_ATTEMPT"


def _fires(attack_type: str, text: str) -> bool:
    rules = [(name, pat) for (at, name, pat) in tr._RULES if at == attack_type]
    assert rules, f"no {attack_type} rule registered"
    return any(pat.search(text) for _name, pat in rules)


# --- Real ITW captures (fleet, 7d to 2026-12-11) + the PoC's generalisable forms ---
POSITIVES = [
    "GET /..%c0%af.env HTTP/1.1",  # ITW 93.152.209.6 -- overlong /
    "GET /..%c0%af..%c0%af.env HTTP/1.1",  # ITW chained
    "GET /%c0%ae%c0%ae%c0%af.env HTTP/1.1",  # ITW overlong .. /
    "GET /..%c1%9c.env HTTP/1.1",  # ITW overlong backslash
    "GET /..%c0%af..%c0%af..%c0%af..%c0%af..%c0%af..%c0%af.env",  # ITW 45.156.87.20
    "GET /protected%c0%ae/secret.aspx HTTP/1.1",  # PoC overlong . in a segment
    "GET /protected%e0%80%afsecret.aspx HTTP/1.1",  # PoC 3-byte overlong /
    "GET /protected/secret.aspx%f0%80%80%af HTTP/1.1",  # complete 4-byte overlong /
    "GET /protected/secret.aspx::$DATA HTTP/1.1",  # NTFS ADS source disclosure
    "GET /protected::$INDEX_ALLOCATION/secret.aspx HTTP/1.1",  # NTFS ADS dir trick
    "GET /x/..%C0%AF.env HTTP/1.1",  # uppercase percent-hex (IGNORECASE)
    # Split-pointer source-disclosure: a backslash dot-dot in the QUERY (`?\..`) that the
    # pre-fix canonicaliser folds back into the path (the public dinosn form + the WinSxS
    # traversal variant seen ITW chained with NemesIIS, 146 rows/7d, zero on legit traffic).
    # No conforming client emits a raw `\` in a request target; the `..` after it is the bug.
    "GET /(X(A))/web.config.js/ssssss/..?\\..\\\\\\?rid=1679c0 HTTP/1.1",  # ITW/PoC disclosure
    "GET /protected/secret.aspx.js/ssssss/..?\\..\\\\\\?rid=1679c0 HTTP/1.1",  # no-cookieless
    "GET /x/Windows/WinSxS/y/default.aspx/sssss/..?\\..\\ HTTP/1.1",  # ITW NemesIIS-chained tail
]

# --- Must NOT fire: our own scanner's fingerprint, truncated fragments, LFI's territory ---
NEGATIVES = [
    "PatchWatch-HP/CVE-2026-105519 (campaign=hl-iis-http-01)",  # our UA
    "GET /pw-nonexistent-92241.aspx HTTP/1.1",  # our baseline-404 calibration
    "GET /PROTEC~1/secret.aspx HTTP/1.1",  # 8.3 derived from our folder name
    "GET /protected/secret.aspx%c0 HTTP/1.1",  # truncated overlong -- sweep artefact
    "GET /protected/secret.aspx%e0%80 HTTP/1.1",  # truncated 3-byte -- sweep artefact
    "GET /foo/../bar/secret.aspx HTTP/1.1",  # plain traversal -- LFI's job
    "GET /%2e%2e/secret.aspx HTTP/1.1",  # encoded dot-segment -- excluded from trunk
    "GET /default.aspx?note=a::b HTTP/1.1",  # :: without $ is not an ADS token
    "GET /_layouts/15/start.aspx HTTP/1.1",  # ordinary SharePoint path
    "GET /search?q=path\\to\\file HTTP/1.1",  # raw backslashes in query but no `\\..` traversal
    "GET /api?redirect=..%2f..%2f HTTP/1.1",  # encoded dot-segment in query, no raw backslash
    "GET /r?u=a=b&next=../x HTTP/1.1",  # plain `../` in query (upstream-normalised) -- not ours
]


def test_verdict_registered_and_high():
    """Dedicated attempt-level verdict, distinct from generic LFI, graded high (serious
    attempt, not a confirmed bypass)."""
    assert any(at == ATYPE for at, _n, _p in tr._RULES)
    assert ATTACK_TYPE_SEVERITY[ATYPE] == "high"


def test_positive_forms_fire():
    for payload in POSITIVES:
        assert _fires(ATYPE, payload), payload


def test_negative_forms_do_not_fire():
    for payload in NEGATIVES:
        assert not _fires(ATYPE, payload), payload
