"""The PAN-OS and FortiGate ingests write the classifier's labels beside the decoy's.

Measured on 2026-11-27: 0 of 155,553 PAN-OS rows and 0 of 4,346 FortiGate rows written in a
day carried a classifier label, while the generic ingest had added them since 11-25 and a
reprocess would have added them here. So one verdict had two spellings depending on whether
a reprocess had passed, and 2,074 logins on one sensor had no `CREDENTIAL`.
"""

from __future__ import annotations

from honeylens.ingest import colabel, fortigate, paloalto


class _Cursor:
    """Enough of a cursor to record the statements an ingest runs, on a migrated schema."""

    def __init__(self) -> None:
        self.statements: list[tuple[str, tuple | None]] = []
        self._last = ""

    def execute(self, sql, params=None):
        self.statements.append((sql, params))
        self._last = sql

    def fetchone(self):
        low = self._last.lower()
        if "information_schema.columns" in low:
            return (2,) if "full_payload" in low else (1,)
        return None

    def fetchall(self):
        return []

    def close(self):
        pass


class _Conn:
    def __init__(self, cur: _Cursor) -> None:
        self._cur = cur

    def cursor(self, *args, **kwargs):
        return self._cur

    def commit(self):
        pass

    def rollback(self):
        pass


FORTI_LOGIN = {
    "timestamp": "2026-11-27T10:00:00+00:00",
    "src_ip": "203.0.113.9",
    "src_port": 40000,
    "event_type": "CREDENTIAL_CAPTURE",
    "path": "/remote/logincheck",
    "method": "POST",
    "query": "",
    "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
    "headers": {"Accept": "application/xml", "Host": "vpn.example"},
    "data": {
        "username": "admin",
        "password": "Spring2026!",
        "body_sample": "ajax=1&username=admin&secretkey=Spring2026%21",
        "elapsed_ms": 3,
    },
}

GP_LOGIN = {
    "timestamp": "2026-11-27T10:00:00+00:00",
    "src_ip": "203.0.113.9",
    "src_port": 40000,
    "honeypot": "paloalto",
    "event_type": "GP_LOGIN",
    "path": "/global-protect/login.esp",
    "method": "POST",
    "query": "",
    "user_agent": "PAN GlobalProtect",
    "headers": {"Host": "gp.example"},
    "data": {"username": "jsmith", "password": "Spring2026", "elapsed_ms": 4},
}


def _stored(cur: _Cursor) -> tuple[str | None, list[tuple]]:
    types, patterns = None, []
    for sql, params in cur.statements:
        low = sql.lower()
        if "insert into sensor_events" in low:
            types = params[8]
        elif "insert into attack_patterns" in low:
            patterns.append(params)
    return types, patterns


def test_a_fortigate_login_carries_credential_beside_its_own_verdict():
    cur = _Cursor()
    fortigate.insert_event(_Conn(cur), FORTI_LOGIN, "evt-1")
    types, _ = _stored(cur)

    assert {"CREDENTIAL", "FORTI_CRED"} <= set(types.split(","))


def test_a_globalprotect_login_carries_vpn_recon_beside_its_own_verdict():
    cur = _Cursor()
    paloalto.insert_event(_Conn(cur), GP_LOGIN, "evt-2", "web")
    types, _ = _stored(cur)

    assert {"PANOS_CRED", "PANOS_GP_CRED", "VPN_RECON"} <= set(types.split(","))


def test_the_vendor_rows_are_written_in_the_canonical_order():
    for module, event, extra in ((fortigate, FORTI_LOGIN, ()), (paloalto, GP_LOGIN, ("web",))):
        cur = _Cursor()
        module.insert_event(_Conn(cur), event, "evt-3", *extra)
        types, _ = _stored(cur)

        assert types.split(",") == sorted(set(types.split(",")))


def test_every_label_in_the_summary_has_a_pattern_row():
    # A label with no pattern row is one the authoritative reprocess erases.
    for module, event, extra in ((fortigate, FORTI_LOGIN, ()), (paloalto, GP_LOGIN, ("web",))):
        cur = _Cursor()
        module.insert_event(_Conn(cur), event, "evt-4", *extra)
        types, patterns = _stored(cur)

        assert set(types.split(",")) == {p[1] for p in patterns}


def test_the_classifier_rows_are_medium_confidence_and_name_their_rule():
    cur = _Cursor()
    fortigate.insert_event(_Conn(cur), FORTI_LOGIN, "evt-5")
    _, patterns = _stored(cur)
    central = [p for p in patterns if len(p) == 6]

    assert central and {p[5] for p in central} == {"medium"}
    assert all(not p[2].startswith("fortigate_") for p in central)


def test_a_password_and_a_user_agent_do_not_become_verdicts():
    # What exposing the stored record to the text rules cost before they were narrowed:
    # `Spring2…` read as a ysoserial gadget, and `ap` in `AppleWebKit`/`application/` as a
    # router with default credentials.
    for module, event, extra in ((fortigate, FORTI_LOGIN, ()), (paloalto, GP_LOGIN, ("web",))):
        cur = _Cursor()
        module.insert_event(_Conn(cur), event, "evt-6", *extra)
        types, _ = _stored(cur)

        assert not {"DESERIALIZE", "AUTH_ATTACK", "RCE"} & set(types.split(","))


def test_a_classifier_failure_leaves_the_decoy_verdict(monkeypatch):
    def _boom(**_kw):
        raise RuntimeError("regex engine")

    monkeypatch.setattr(colabel, "classify_event_row", _boom)
    cur = _Cursor()
    fortigate.insert_event(_Conn(cur), FORTI_LOGIN, "evt-7")
    types, _ = _stored(cur)

    assert types == "FORTI_CRED"


def test_the_classifier_does_not_repeat_a_row_the_decoy_already_wrote():
    rows = colabel.central_rows(
        "GET /global-protect/login.esp",
        "https",
        {"honeypot": "paloalto"},
        4443,
        own=[("VPN_RECON", "vpn_globalprotect_portal")],
    )

    assert ("VPN_RECON", "vpn_globalprotect_portal") not in [r[:2] for r in rows]
