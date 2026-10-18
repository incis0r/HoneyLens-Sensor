"""The NG catch-all stores an Oracle TNS connect in metadata['connect_data'] and sets no
payload field, so classify_event_row short-circuited on the empty payload and the ORACLE_TNS
text rules never saw the descriptor. Measured 2026-12-08: sensor-f serves :1521 with the
honeypotng catch-all (protocol "oracle"), 1916 rows, 100% unlabelled. The dedicated hp_oracle
self-verdicts ORACLE_SCAN, so this gap is specific to the catch-all shape.

Fix: when a row has no payload but carries connect_data, the connect string is fed to the rule
engine as the payload. A bare connect (no descriptor) still carries no evidence and keeps the
fast path.
"""

from honeylens.classification.attack_classifier import classify_event_row


def _types(hits):
    return {h[0] for h in hits}


def test_tns_version_enum_without_payload_classifies_oracle_tns():
    md = {
        "protocol": "oracle",
        "phase": "connect",
        "port": 1521,
        "tns_type": 1,
        # decoded TNS connect as the catch-all stores it: a few header bytes then the descriptor
        "connect_data": "8,A 3:AA(DESCRIPTION=(CONNECT_DATA=(COMMAND=version)))",
    }
    assert "ORACLE_TNS" in _types(classify_event_row(None, "oracle", md))


def test_tns_sid_enum_without_payload_classifies():
    md = {"protocol": "oracle", "connect_data": "(DESCRIPTION=(CONNECT_DATA=(SID=XE)))"}
    assert "ORACLE_TNS" in _types(classify_event_row(None, "oracle", md))


def test_tns_service_name_enum_without_payload_classifies():
    md = {"protocol": "oracle", "connect_data": "(CONNECT_DATA=(SERVICE_NAME=XEPDB1))"}
    assert "ORACLE_TNS" in _types(classify_event_row(None, "oracle", md))


def test_bare_tns_connect_without_descriptor_stays_unlabelled():
    md = {"protocol": "oracle", "phase": "connect", "port": 1521, "connect_data": ""}
    assert classify_event_row(None, "oracle", md) == []


def test_payloadless_row_without_connect_data_keeps_the_fast_path():
    assert classify_event_row(None, "TCP", {"foo": "bar"}) == []
    assert classify_event_row(None, None, None) == []


def test_the_history_gets_an_additive_backfill_profile():
    from honeylens.classification import text_rules as t
    from honeylens.tools import backfill_rule_profile as tool

    p = tool.PROFILES["oracle-tns-connect"]
    reg = {n for a, n, _ in t._RULES}
    assert p.rules <= reg  # every rule the profile names still exists
    # the profile covers the whole ORACLE_TNS family, so a new rule forces an update here
    assert {n for a, n, _ in t._RULES if a == "ORACLE_TNS"} == p.rules
    assert p.slice_sql.count("%s") == 2 + len(tool._SLICE_ARGS[p.name])
    assert tool._SLICE_ARGS[p.name] == ["honeypotng"]
