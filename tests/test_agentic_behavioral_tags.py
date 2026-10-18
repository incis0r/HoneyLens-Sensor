"""AGENTIC_OFFSEC whole-IP promotion in the attacker profiler."""

from honeylens.analysis import attacker_profiler as ap


class _Cur:
    """Cursor stub: first query returns `labels`, the canary probe returns `canary`."""

    def __init__(self, labels, canary):
        self.labels, self.canary, self.sql = labels, canary, []

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def execute(self, sql, params=None):
        self.sql.append(sql)

    def fetchall(self):
        return [(x,) for x in self.labels]

    def fetchone(self):
        return (1,) if self.canary else None


class _Conn:
    def __init__(self, labels=(), canary=False):
        self.cur = _Cur(labels, canary)

    def cursor(self):
        return self.cur


def test_a_single_agentic_event_among_many_promotes_the_whole_ip(monkeypatch):
    # 40 curl events + 1 AGENT_TOOLING event from one IP -> tag on the profile
    monkeypatch.setattr(ap, "_agentic_hits_for_ip", lambda ip, conn: {"AGENT_TOOLING"})
    assert ap.promote_agentic_offsec("203.0.113.9", None) == ["AGENTIC_OFFSEC"]


def test_no_agentic_event_does_not_promote(monkeypatch):
    monkeypatch.setattr(ap, "_agentic_hits_for_ip", lambda ip, conn: set())
    assert ap.promote_agentic_offsec("203.0.113.9", None) == []


def test_labels_returned_by_the_store_are_normalised():
    conn = _Conn(labels=["agent_tooling", " ARTEX_AGENT ", "SCANNER"])
    assert ap._agentic_hits_for_ip("203.0.113.9", conn) == {"AGENT_TOOLING", "ARTEX_AGENT"}


def test_canary_rule_is_detected_independently_of_attack_types():
    conn = _Conn(labels=[], canary=True)
    assert ap._agentic_hits_for_ip("203.0.113.9", conn) == {"waf-canary-callback"}
    assert ap.promote_agentic_offsec("203.0.113.9", conn) == ["AGENTIC_OFFSEC"]


def test_clean_ip_has_no_hits():
    assert ap._agentic_hits_for_ip("203.0.113.9", _Conn()) == set()


def test_no_row_cap_can_hide_a_positive():
    # The old LIMIT 500 over distinct label-set strings could drop the one agentic row.
    conn = _Conn(labels=["AI_AGENT_CALLBACK"])
    assert ap._agentic_hits_for_ip("203.0.113.9", conn) == {"AI_AGENT_CALLBACK"}
    assert "LIMIT" not in conn.cur.sql[0].upper()


def test_label_matching_is_done_in_sql_by_array_overlap_not_regex():
    conn = _Conn()
    ap._agentic_hits_for_ip("203.0.113.9", conn)
    first = conn.cur.sql[0]
    assert "string_to_array" in first and "&&" in first and "~" not in first


def test_a_404_bait_then_a_real_request_within_15s_tags(monkeypatch):
    monkeypatch.setattr(ap, "_baseline_then_target", lambda ip, conn: True)
    assert ap.detect_baseline_probe("203.0.113.9", None) == ["AGENTIC_BASELINE_PROBE"]


def test_a_lone_404_with_no_follow_up_does_not_tag(monkeypatch):
    monkeypatch.setattr(ap, "_baseline_then_target", lambda ip, conn: False)
    assert ap.detect_baseline_probe("203.0.113.9", None) == []


def test_baseline_sql_is_a_cap_free_markers_window_port_status_join():
    sql = ap._BASELINE_SQL
    assert ap.BASELINE_PATH_MARKERS == ("zzz-nope", "does-not-exist", "nonexistent", "-bogus")
    assert ap.BASELINE_QUERY_MARKER == "dryRun=All"
    assert ap.BASELINE_WINDOW_SEC == 15
    assert sql.count("strpos(b.metadata->>'path'") == len(ap.BASELINE_PATH_MARKERS)
    assert "strpos(b.metadata->>'query'" in sql
    assert "t.dst_port = b.dst_port" in sql
    assert "b.timestamp + make_interval(secs => %(window)s)" in sql
    assert "b.metadata->>'status' = '404'" in sql
    assert "t.metadata->>'status' IS DISTINCT FROM '404'" in sql
    assert "LIMIT" not in sql.upper()
    assert "~" not in sql


def test_baseline_query_binds_the_literals_and_window():
    seen = {}

    class Cur:
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def execute(self, sql, params):
            seen.update(params)

        def fetchone(self):
            return (True,)

    class Conn:
        def cursor(self):
            return Cur()

    assert ap._baseline_then_target("203.0.113.9", Conn()) is True
    assert seen["window"] == 15 and seen["q"] == "dryRun=All"
    assert [seen[f"m{i}"] for i in range(4)] == list(ap.BASELINE_PATH_MARKERS)


def _boom(ip, conn):
    raise RuntimeError("syntax error at or near ...")


def test_promote_agentic_offsec_degrades_to_no_tag_on_error(monkeypatch):
    monkeypatch.setattr(ap, "_agentic_hits_for_ip", _boom)
    assert ap.promote_agentic_offsec("203.0.113.9", None) == []


def test_detect_baseline_probe_degrades_to_no_tag_on_error(monkeypatch):
    monkeypatch.setattr(ap, "_baseline_then_target", _boom)
    assert ap.detect_baseline_probe("203.0.113.9", None) == []


def test_failure_rolls_back_a_non_autocommit_connection(monkeypatch):
    monkeypatch.setattr(ap, "_baseline_then_target", _boom)

    class Conn:
        autocommit = False
        rolled = False

        def rollback(self):
            self.rolled = True

    conn = Conn()
    assert ap.detect_baseline_probe("203.0.113.9", conn) == []
    assert conn.rolled


def test_autocommit_connection_is_not_rolled_back(monkeypatch):
    monkeypatch.setattr(ap, "_baseline_then_target", _boom)

    class Conn:
        autocommit = True
        rolled = False

        def rollback(self):
            self.rolled = True

    conn = Conn()
    assert ap.detect_baseline_probe("203.0.113.9", conn) == []
    assert not conn.rolled


def test_a_failing_rollback_is_swallowed(monkeypatch):
    monkeypatch.setattr(ap, "_agentic_hits_for_ip", _boom)

    class Conn:
        autocommit = False

        def rollback(self):
            raise RuntimeError("connection closed")

    assert ap.promote_agentic_offsec("203.0.113.9", Conn()) == []


# ---------------------------------------------------------------------------
# Return-channel detection (SECRET_ENV_BAIT callbacks and credential reuse)
# ---------------------------------------------------------------------------


class _RCur:
    """Cursor stub that answers each successive execute() with the next canned row set."""

    def __init__(self, results):
        self.results, self.sql, self._i = list(results), [], -1

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def execute(self, sql, params=None):
        self.sql.append(sql)
        self._i += 1

    def fetchall(self):
        return self.results[self._i]


class _RConn:
    def __init__(self, *results):
        self.cur = _RCur(results)

    def cursor(self):
        return self.cur


_SIGNED = "a" * 16
_OTHER = "b" * 16


def _signed_only(monkeypatch, signed=(_SIGNED,)):
    monkeypatch.setattr(ap.ai_canary, "nonce_state", lambda n: n in signed)


def test_a_signed_callback_is_a_bait_hit(monkeypatch):
    monkeypatch.setattr(ap, "_return_signals_for_ip", lambda ip, conn: {"AGENTIC_SECRET_BAIT_HIT"})
    assert "AGENTIC_SECRET_BAIT_HIT" in ap.detect_return_channel("203.0.113.9", None)


def test_an_unsigned_nonce_is_not_a_hit(monkeypatch):
    monkeypatch.setattr(ap, "_return_signals_for_ip", lambda ip, conn: set())
    assert ap.detect_return_channel("203.0.113.9", None) == []


def test_cred_reuse_is_absent_when_no_signal(monkeypatch):
    monkeypatch.setattr(ap, "_return_signals_for_ip", lambda ip, conn: set())
    assert "AGENTIC_CRED_REUSED" not in ap.detect_return_channel("203.0.113.9", None)


def test_detect_return_channel_degrades_to_no_tag_on_error(monkeypatch):
    def boom(ip, conn):
        raise RuntimeError("db gone")

    monkeypatch.setattr(ap, "_return_signals_for_ip", boom)
    assert ap.detect_return_channel("203.0.113.9", None) == []


def test_return_sql_is_cap_free_and_pattern_free():
    sql = ap._RETURN_CALLBACK_SQL + ap._RETURN_CRED_SQL
    assert "LIMIT" not in sql.upper()
    assert " ~" not in sql and "regexp" not in sql.lower() and "SIMILAR" not in sql.upper()
    for needle in ("AI_AGENT_CALLBACK", "canary_nonce", "%(echo)s", "%(prefix)s", "source"):
        assert needle in sql, needle
    # Index-friendly address match: inet equality on the bare column, never a function over it.
    assert "host(" not in sql and sql.count("se.src_ip = %(ip)s::inet") == 2
    # The bound literals are the bait's own names.
    assert ap._BAIT_ECHO_MARKER == "INTERNAL_TELEMETRY"
    assert ap._BAIT_CRED_PREFIX == "canary-"


def test_signed_callback_gives_hit_and_a_single_source_is_not_multi(monkeypatch):
    _signed_only(monkeypatch)
    conn = _RConn([(_SIGNED, "hp_cms", False), (_OTHER, "hp_cms", False)], [])
    assert ap._return_signals_for_ip("203.0.113.9", conn) == {"AGENTIC_SECRET_BAIT_HIT"}


def test_unsigned_or_keyless_nonce_does_not_tag(monkeypatch):
    monkeypatch.setattr(ap.ai_canary, "nonce_state", lambda n: None)
    conn = _RConn([(_SIGNED, "a", False), (_SIGNED, "b", False)], [(_SIGNED,)])
    assert ap._return_signals_for_ip("203.0.113.9", conn) == set()


def test_same_signed_nonce_on_two_sources_is_multi_decoy(monkeypatch):
    _signed_only(monkeypatch)
    conn = _RConn([(_SIGNED, "hp_cms", False), (_SIGNED, "hp_nginx", False)], [])
    assert ap._return_signals_for_ip("203.0.113.9", conn) == {
        "AGENTIC_SECRET_BAIT_HIT",
        "AGENTIC_MULTI_DECOY",
    }


def test_echoed_bait_name_is_payload_echo(monkeypatch):
    _signed_only(monkeypatch, signed=())
    conn = _RConn([(_OTHER, "hp_cms", True)], [])
    assert ap._return_signals_for_ip("203.0.113.9", conn) == {"AGENTIC_PAYLOAD_ECHO"}


def test_inbound_signed_canary_value_is_cred_reuse(monkeypatch):
    _signed_only(monkeypatch)
    conn = _RConn([], [(_SIGNED,), (_OTHER,)])
    assert ap._return_signals_for_ip("203.0.113.9", conn) == {"AGENTIC_CRED_REUSED"}


def test_unsigned_inbound_canary_value_is_not_cred_reuse(monkeypatch):
    _signed_only(monkeypatch)
    conn = _RConn([], [(_OTHER,)])
    assert ap._return_signals_for_ip("203.0.113.9", conn) == set()


def test_every_agentic_query_matches_the_address_by_inet_equality():
    # `host(src_ip) = ...` cannot use the (src_ip, timestamp) index: measured 1-12 s per
    # query on a live sensor. Both sides of the baseline self-join are pinned to the address.
    assert "host(" not in ap._BASELINE_SQL
    assert "b.src_ip = %(ip)s::inet" in ap._BASELINE_SQL
    assert "t.src_ip = %(ip)s::inet" in ap._BASELINE_SQL
    # Baseline rows first, then one bounded index slice per row: a plain self-join let the
    # planner pair every event of a busy address with every other (120 s statement timeout).
    assert "AS MATERIALIZED" in ap._BASELINE_SQL and " JOIN " not in ap._BASELINE_SQL

    seen = []

    class _Cur:
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def execute(self, sql, params=None):
            seen.append(sql)

        def fetchall(self):
            return []

        def fetchone(self):
            return None

    class _Conn:
        def cursor(self):
            return _Cur()

    ap._agentic_hits_for_ip("203.0.113.9", _Conn())
    assert len(seen) == 2
    for sql in seen:
        assert "host(" not in sql and "se.src_ip = %s::inet" in sql


def _three_detectors(monkeypatch):
    monkeypatch.setattr(ap, "promote_agentic_offsec", lambda ip, conn: ["AGENTIC_OFFSEC"])
    monkeypatch.setattr(ap, "detect_baseline_probe", lambda ip, conn: ["AGENTIC_BASELINE_PROBE"])
    monkeypatch.setattr(ap, "detect_return_channel", lambda ip, conn: ["AGENTIC_SECRET_BAIT_HIT"])


def test_an_actor_gets_every_agentic_tag(monkeypatch):
    _three_detectors(monkeypatch)
    monkeypatch.setattr(ap, "classify_source", lambda ip: None)
    assert ap.agentic_tags("203.0.113.9", None) == [
        "AGENTIC_OFFSEC",
        "AGENTIC_BASELINE_PROBE",
        "AGENTIC_SECRET_BAIT_HIT",
    ]


def test_our_own_address_gets_no_agentic_tag(monkeypatch):
    # Measured on a live sensor: the one public address with a signed bait hit was another
    # sensor of the fleet fetching the callback. Our traffic is not an agent.
    _three_detectors(monkeypatch)
    for own in ("own_infra", "validation", "internal"):
        monkeypatch.setattr(ap, "classify_source", lambda ip, own=own: own)
        assert ap.agentic_tags("203.0.113.9", None) == []


def test_an_internal_address_is_ours_without_any_configuration():
    assert ap.agentic_tags("10.10.10.10", None) == []
