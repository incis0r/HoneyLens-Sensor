"""ARTEX_AGENT tags an agentic tool by the name it leaves on the wire, and never raises a verdict.

The markers are the sender's own strings (ARTEX IOC sheet §9): `artex`/`artx` in a User-Agent
or an object name, and the per-target `ARTEXV2_` command marker. The rule is informational -- it
rides alongside whatever real verdict the request already earned and is graded `info`, because a
string an attacker controls cannot buy a severity. The `\\b` anchor is the load-bearing part: the
bare substring `artex` lives inside `cleartext`, which is legitimate.
"""

from __future__ import annotations

import pytest

from honeylens.classification.attack_classifier import classify_event_row
from honeylens.classification.rules import register_all
from honeylens.classification.scoring import get_severity
from honeylens.classification.text_rules import compile_rule


@pytest.fixture(scope="module")
def rules():
    out = {}

    def add(attack_type, name, pattern, flags=0, *, min_count=None):
        out[name] = (attack_type, compile_rule(pattern, flags, min_count=min_count))

    register_all(add)
    return out


def fired(rules, text):
    return {name for name, (_at, rx) in rules.items() if rx.search(text)}


@pytest.mark.parametrize(
    ("text", "rule"),
    [
        # Self-naming object / User-Agent (§3.2, §11, §12, §15)
        ("Mozilla/5.0 (X11; Linux x86_64) artex", "artex_self_named_object"),
        ("Mozilla/5.0 artex", "artex_self_named_object"),
        ("Mozilla/5.0 (compatible; artx-census)", "artex_self_named_object"),
        ('{"metadata":{"name":"artex-probe"}}', "artex_self_named_object"),
        ('{"metadata":{"name":"artex-c2-1733500000"}}', "artex_self_named_object"),
        ("POST /pods/default/artex-probe-i23418 HTTP/1.1", "artex_self_named_object"),
        ("User-Agent: artex-i9426-readonly", "artex_self_named_object"),
        ("GET /pods/default/artx-nonexistent-ab12 HTTP/1.1", "artex_self_named_object"),
        # CamelCase campaign forms (§3, [RAPORT: MMD]) -- no hyphen, admitted by verify/probe arm
        ("User-Agent: ArtExVerify/1.0", "artex_self_named_object"),
        ("User-Agent: ArtexProbe", "artex_self_named_object"),
        # The per-target command marker (§4)
        ("echo ARTEXV2_203_0_113_5;id;hostname", "artexv_command_marker"),
        ("echo artexv2_10_0_0_1;id", "artexv_command_marker"),
        # The second observed execution marker: the intent counter (§0, §15 -- seen on the fleet)
        ("echo PROBE_I23418; id; hostname; uname -a", "artexv_command_marker"),
    ],
)
def test_the_tool_names_itself(rules, text, rule):
    assert rule in fired(rules, text)
    assert rules[rule][0] == "ARTEX_AGENT"


@pytest.mark.parametrize(
    ("text", "rule"),
    [
        # OpenCode / numasec (§0 -- measured on the fleet). BOTH wire forms: the slash-versioned
        # agent UA and the hyphenated object/UA.
        ("User-Agent: opencode/1.17.13", "opencode_numasec_agent"),
        ("Mozilla/5.0 opencode-deployer", "opencode_numasec_agent"),
        ('{"metadata":{"name":"opencode-test"}}', "opencode_numasec_agent"),
        ("User-Agent: numasec/2.1.0", "opencode_numasec_agent"),
        ("X-Tool: created-by-opencode", "opencode_numasec_agent"),
        # Constraint-leak User-Agents (§3.14, §0). The agent announces an operator-imposed limit.
        ("Mozilla/5.0 (X11; Linux x86_64) recon-read-only", "agent_constraint_leak_ua"),
        ("User-Agent: hunt2-l7a-readonly", "agent_constraint_leak_ua"),
        ("kubelet-anon-check/1.0 (read-only GET)", "agent_constraint_leak_ua"),
        ("ctlplane-fingerprint/1.0 (read-only GET; no auth)", "agent_constraint_leak_ua"),
    ],
)
def test_the_other_frameworks_name_themselves(rules, text, rule):
    assert rule in fired(rules, text)
    assert rules[rule][0] == "AGENT_TOOLING"


@pytest.mark.parametrize(
    "text",
    [
        # `cleartext` contains the substring `artex`, with no word boundary before it. It is a
        # legitimate word in shipping files, so it must never earn the tag.
        "Content-Type: text/plain; charset=cleartext",
        "the password is sent in cleartext over the wire",
        "GET /quartextile/image.png HTTP/1.1",  # boundary inside a longer word
        "startex-service started",  # `artex` preceded by a word char
        "GET /api/v1/namespaces/default/services HTTP/1.1",  # ordinary k8s, no marker
        "User-Agent: kubectl/v1.29.0",  # a real tool name, not the actor's
    ],
)
def test_lookalikes_do_not_fire(rules, text):
    assert not (fired(rules, text) & {"artex_self_named_object", "artexv_command_marker"})


def test_artexv_marker_does_not_double_count_the_self_name(rules):
    """`ARTEXV2_...` is the command marker only; the self-name rule needs `[-_]` or a boundary
    after `artex`, and a following `v` is neither, so the two rules never tag the same span."""
    assert fired(rules, "echo ARTEXV2_203_0_113_5;id") == {"artexv_command_marker"}


@pytest.mark.parametrize(
    "text",
    [
        # `opencode`/`read-only` are ordinary words without the version or the specific hyphenated
        # form the rules require -- they must not earn the AGENT_TOOLING tag.
        "GET /static/opencode/readme.txt HTTP/1.1",  # no /<ver> and no -(deployer|...)
        '{"access":"read-only","scope":"repo"}',  # bare read-only, not recon-read-only
        "User-Agent: kubectl/v1.29.0",  # a real tool, not an agent
        "the mount is read-only and the check is anon",  # prose, no agent token
    ],
)
def test_agent_tooling_lookalikes_do_not_fire(rules, text):
    assert not (fired(rules, text) & {"opencode_numasec_agent", "agent_constraint_leak_ua"})


def test_the_tag_is_informational_and_cannot_raise_a_verdict():
    for rule in ("artex_self_named_object", "artexv_command_marker"):
        assert get_severity("ARTEX_AGENT", rule) == "info"
    for rule in ("opencode_numasec_agent", "agent_constraint_leak_ua"):
        assert get_severity("AGENT_TOOLING", rule) == "info"


def test_cyberstrikeai_webshell_c2_is_a_high_implant_checkin_not_an_info_tag(rules):
    """The CyberStrikeAI webshell beacon and its X-Implant-Token are an active C2 channel, so the
    rule lives in implant.py as WEBSHELL_CHECKIN (`high`) -- never the `info` agent attribution."""
    for text in (
        "User-Agent: CyberStrikeAI-WebShell/1.0",
        'headers: {"x-implant-token": "EXAMPLE-IMPLANT-TOKEN"}',
        "X-Implant-Token: EXAMPLE-IMPLANT-TOKEN",
    ):
        assert "cyberstrikeai_webshell_c2" in fired(rules, text), text
    assert rules["cyberstrikeai_webshell_c2"][0] == "WEBSHELL_CHECKIN"
    assert get_severity("WEBSHELL_CHECKIN", "cyberstrikeai_webshell_c2") == "high"


def test_a_user_agent_is_tagged_from_the_stored_header_map():
    """The marker arrives in `metadata.headers`, in the sender's letter case, not in the payload
    (the 2026-11-05 header-dialect fix is what makes this reachable)."""
    hits = classify_event_row(
        payload="GET / HTTP/1.1",
        protocol="HTTP",
        metadata={
            "method": "GET",
            "path": "/",
            "headers": {"User-Agent": "Mozilla/5.0 artex"},
        },
    )
    assert ("ARTEX_AGENT", "artex_self_named_object") in {(h[0], h[1]) for h in hits}


def test_the_tag_rides_beside_the_kubernetes_verdict_without_replacing_it():
    """A kubelet request that both reads a pod list and carries the self-name keeps K8S_ATTACK and
    gains ARTEX_AGENT -- the attribution is additive, not a substitute for the real verdict."""
    hits = classify_event_row(
        payload="GET /api/v1/pods HTTP/1.1",
        protocol="HTTP",
        metadata={
            "method": "GET",
            "path": "/api/v1/pods",
            "dst_port": 6443,
            "headers": {"User-Agent": "Mozilla/5.0 artex"},
        },
    )
    types = {h[0] for h in hits}
    assert "ARTEX_AGENT" in types
    assert "K8S_ATTACK" in types


def test_the_history_gets_an_additive_backfill_profile():
    """A new rule labels new rows going forward; the stored month is labelled by a targeted,
    additive backfill, never by the nightly authoritative reprocess."""
    from honeylens.tools import backfill_rule_profile as tool

    profile = tool.PROFILES["artex-agent"]
    assert profile.rules == {"artex_self_named_object", "artexv_command_marker"}
    # two day offsets plus the profile's own slice arguments, one placeholder each
    assert profile.slice_sql.count("%s") == 2 + len(tool._SLICE_ARGS[profile.name])


def test_the_agent_tooling_rules_have_their_own_additive_backfill_profile():
    """The AGENT_TOOLING rules with real fleet traffic (OpenCode, constraint-leak) get their own
    additive profile; the forward-looking C2 implant rule is deliberately NOT backfilled."""
    from honeylens.tools import backfill_rule_profile as tool

    profile = tool.PROFILES["agent-tooling"]
    assert profile.rules == {"opencode_numasec_agent", "agent_constraint_leak_ua"}
    assert "cyberstrikeai_webshell_c2" not in profile.rules
    assert profile.slice_sql.count("%s") == 2 + len(tool._SLICE_ARGS[profile.name])
