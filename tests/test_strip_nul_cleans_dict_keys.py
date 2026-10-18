"""``strip_nul`` must clean dictionary keys, not only values.

Measured 2026-11-21 on `sensor-a`: the `honeypot-http` ingest queue had been stalled for 123 hours
behind one event. A scanner sent a header whose *name* contains a NUL byte; the decoy stores
request headers as a dict keyed by the name the sender chose, ``strip_nul`` walked the dict and
cleaned every value, and the key went to PostgreSQL untouched. ``jsonb`` refuses ``\\u0000``,
the insert failed, the position did not advance and the timer retried the same row for five
days — 0 failed units, 0 rows stored, every later event queued behind it.

A header name is sender-controlled text exactly like a header value.
"""

from __future__ import annotations

import json

from honeylens.sanitise import strip_nul


def test_a_nul_in_a_header_name_is_removed():
    event = {"headers": {"X-Evil\x00Name": "v", "Host": "scanner.example"}}

    clean = strip_nul(event)

    assert clean == {"headers": {"X-EvilName": "v", "Host": "scanner.example"}}
    assert "\\u0000" not in json.dumps(clean)


def test_control_characters_in_a_key_are_removed_like_in_a_value():
    assert strip_nul({"a\x01b": "c\x01d"}) == {"ab": "cd"}


def test_keys_are_cleaned_at_every_depth():
    nested = {"outer\x00": [{"inner\x00": ("x\x00",)}]}

    assert strip_nul(nested) == {"outer": [{"inner": ("x",)}]}


def test_a_key_that_is_not_text_is_left_alone():
    assert strip_nul({1: "a\x00", None: "b"}) == {1: "a", None: "b"}


def test_two_names_that_differ_only_by_a_nul_do_not_lose_a_value_silently():
    # Both values survive: the second name keeps a suffix rather than overwriting the first,
    # because which of two sender-supplied headers "wins" is not ours to decide.
    clean = strip_nul({"X-A": "first", "X-A\x00": "second"})

    assert sorted(clean.values()) == ["first", "second"]
    assert "X-A" in clean and len(clean) == 2


def test_many_names_that_collapse_to_one_cost_linear_time():
    # The sender chooses how many header names differ only by control characters. Looking for
    # a free suffix from 2 again for every one of them is quadratic, and this function runs in
    # the ingest path: a slow record there is the stall this file exists to prevent.
    import time

    n = 6000
    crowd = {"X-A" + "\x00" * i: i for i in range(n)}

    t0 = time.perf_counter()
    clean = strip_nul(crowd)
    elapsed = time.perf_counter() - t0

    assert sorted(clean.values()) == list(range(n))
    assert elapsed < 1.0, f"{elapsed:.2f} s for {n} colliding keys"


def test_a_suffixed_name_never_overwrites_a_name_the_sender_really_sent():
    clean = strip_nul({"X-A": 1, "X-A\x00": 2, "X-A#2": 3, "X-A\x00\x00": 4})

    assert sorted(clean.values()) == [1, 2, 3, 4]
    assert clean["X-A"] == 1 and clean["X-A#2"] == 3
