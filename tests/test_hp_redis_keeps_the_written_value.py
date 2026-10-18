"""The Redis decoy keeps the value a client writes.

Measured in the 2026-11-25 review: for three of eleven writers of an SSH key the ``set`` row
held only the opening token of a quoted inline argument (the parser split on whitespace), and
an ``ssh-rsa`` key was cut at 200 characters on the row and at 181 in the session summary. The
join from a Redis key write to an SSH login by key fingerprint worked only for short key types.
"""

from __future__ import annotations

import hashlib

from tests.test_hp_redis_exploit import _resp, run_session

_RSA = "ssh-rsa " + "AAAAB3NzaC1yc2E" + "A" * 357 + " root@host"
_VALUE = f"\n\n{_RSA}\n\n"


def _set_events(events):
    return [a[2] for a, _k in events if a[2].get("phase") == "set"]


def test_a_resp_set_keeps_the_whole_key(monkeypatch):
    _, events = run_session(_resp("SET", "crackit", _VALUE), monkeypatch)

    (row,) = _set_events(events)
    assert row["value"] == _VALUE
    assert row["value_len"] == len(_VALUE.encode())
    assert row["value_sha256"] == hashlib.sha256(_VALUE.encode()).hexdigest()
    assert "value_truncated" not in row


def test_an_inline_quoted_value_is_one_argument(monkeypatch):
    inline = b'set crackit "\\n\\nssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA root@host\\n\\n"\r\n'

    _, events = run_session(inline, monkeypatch)

    (row,) = _set_events(events)
    assert row["key"] == "crackit"
    assert row["value"] == "\n\nssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA root@host\n\n"


def test_an_inline_single_quoted_value_is_one_argument(monkeypatch):
    _, events = run_session(b"SET k 'a b c'\r\n", monkeypatch)

    assert _set_events(events)[0]["value"] == "a b c"


def test_an_unbalanced_quote_falls_back_to_whitespace(monkeypatch):
    _, events = run_session(b'SET k "a b\r\n', monkeypatch)

    (row,) = _set_events(events)
    assert row["key"] == "k"
    assert row["value"] == '"a'


def test_a_value_above_the_cap_is_marked_and_still_hashed_whole(monkeypatch):
    big = "x" * 20000

    _, events = run_session(_resp("SET", "k", big), monkeypatch)

    (row,) = _set_events(events)
    assert row["value_truncated"] is True
    assert row["value_len"] == 20000
    assert len(row["value"]) < 20000
    assert row["value_sha256"] == hashlib.sha256(big.encode()).hexdigest()


def test_the_session_summary_does_not_cut_a_key(monkeypatch):
    _, events = run_session(_resp("SET", "crackit", _VALUE), monkeypatch)

    (summary,) = [a[2] for a, _k in events if a[2].get("phase") == "session_end"]
    assert _RSA in summary["command_list"][0]
