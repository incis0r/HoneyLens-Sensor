"""Three rules whose cost grew with the square or the cube of the input.

Found 2026-12-05 by timing the rule set on hostile input: 2 kB of `../` with no file name
after it held `claude_lfi_bash_history_traversal` for 11 s and
`claude_lfi_encoded_passwd_traversal` for 13 s; 4 kB took more than 40 s each, and the
classifier reads 8 kB. One request could stop the ingest for minutes. A run of spaces did the
same, more mildly, to `sqli_classic_tautology` (1.6 s at 8 kB).
"""

from __future__ import annotations

import time

import pytest

from honeylens.classification import text_rules

RULES = {name: regex for _, name, regex in text_rules._RULES}
CAP = 8192


@pytest.mark.parametrize(
    "rule, hostile",
    [
        ("claude_lfi_bash_history_traversal", "../" * (CAP // 3)),
        ("claude_lfi_encoded_passwd_traversal", "../" * (CAP // 3)),
        ("claude_lfi_encoded_passwd_traversal", "%2e%2e/" * (CAP // 7)),
        ("sqli_classic_tautology", '"command":' + " " * CAP + '"type"'),
        ("sqli_classic_tautology", "or " * (CAP // 3)),
    ],
)
def test_cost_at_the_classifier_cap_is_bounded(rule, hostile):
    start = time.perf_counter()
    assert RULES[rule].search(hostile) is None
    assert time.perf_counter() - start < 2.0  # was minutes; ~0.15 s on a laptop


@pytest.mark.parametrize(
    "rule, text",
    [
        ("claude_lfi_bash_history_traversal", "/../../../root/.bash_history"),
        ("claude_lfi_bash_history_traversal", "?f=" + "../" * 300 + "home/bob/.bash_history"),
        ("claude_lfi_encoded_passwd_traversal", "%2e%2e/%2e%2e/etc/passwd"),
        ("claude_lfi_encoded_passwd_traversal", "..\\..\\windows\\system32"),
        ("claude_lfi_encoded_passwd_traversal", "?p=" + "../" * 400 + "etc/passwd"),
        ("sqli_classic_tautology", "' or 1=1--"),
        ("sqli_classic_tautology", "x' OR '1'='1"),
        ("sqli_classic_tautology", 'a" or "5" = "5'),
    ],
)
def test_they_still_match_what_they_matched(rule, text):
    assert RULES[rule].search(text)


@pytest.mark.parametrize(
    "rule, text",
    [
        ("claude_lfi_bash_history_traversal", "../../.bash_history"),
        ("claude_lfi_encoded_passwd_traversal", "/etc/passwd"),
        ("sqli_classic_tautology", "order by 1"),
    ],
)
def test_and_still_leave_alone_what_they_left_alone(rule, text):
    assert RULES[rule].search(text) is None
