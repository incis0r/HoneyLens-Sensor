"""A dot in a Bearer value does not make it a JWT, and its pieces are not graded as Base64.

Measured on 2026-11-27: a forged `kubectl` sent a cloud access token of the form
`<prefix>.<letter>.<opaque body>` — 4, 1 and 1,017 characters — to the Kubernetes decoy on
four sensors. Two of its pieces are `len % 4 == 1`, and the CVE-2026-114938 label went on
eight rows; with three earlier ones the label stood at 11 true and 11 false.
"""

from __future__ import annotations

import base64

from honeylens.b64_shape import b64_shape, carrier_shapes, is_jwt_shaped
from honeylens.classification.attack_classifier import _b64_carrier_hits

CLOUD_TOKEN = "ya29." + "c." + "A" * 1017


def _jwt(*parts: bytes) -> str:
    return ".".join(base64.urlsafe_b64encode(p).decode().rstrip("=") for p in parts)


def _stored(token: str, carrier: str = "bearer") -> list[dict]:
    """What a decoy image built before this change wrote for a dotted value."""
    return [
        {"carrier": carrier, "segment": i, "shape": b64_shape(segment)}
        for i, segment in enumerate(token.split("."))
    ]


def test_a_jwt_is_three_parts_with_a_json_header():
    assert is_jwt_shaped(_jwt(b'{"alg":"HS256"}', b'{"sub":"1"}', b"sig").split("."))
    assert not is_jwt_shaped(CLOUD_TOKEN.split("."))
    assert not is_jwt_shaped(["a", "b"])
    assert not is_jwt_shaped(["AAAA", "BBBB", "CCCC"])


def test_the_decoy_records_a_dotted_non_jwt_whole_as_an_opaque_token():
    records = carrier_shapes(headers={"authorization": f"Bearer {CLOUD_TOKEN}"})

    assert [(r["carrier"], r["segment"]) for r in records] == [("bearer_opaque", 0)]
    assert _b64_carrier_hits({"b64_carriers": records}) == []


def test_rows_already_stored_segment_by_segment_are_not_labelled_either():
    assert _b64_carrier_hits({"b64_carriers": _stored(CLOUD_TOKEN)}) == []


def test_a_real_jwt_with_a_malformed_segment_is_still_graded():
    token = _jwt(b'{"alg":"HS256"}', b'{"sub":"1"}') + "." + "A" * 65
    hits = _b64_carrier_hits({"b64_carriers": _stored(token)})

    assert [h[0] for h in hits] == ["CVE_2026_114938"]
    assert hits[0][2].startswith("bearer[2]")


def test_illegal_padding_inside_a_non_jwt_piece_is_still_a_finding():
    records = _stored("ya29.c.AAA=AAAA")
    hits = _b64_carrier_hits({"b64_carriers": records})

    assert [h[1] for h in hits] == ["java4shell_b64_illegal_padding"]


def test_a_basic_blob_next_to_a_non_jwt_bearer_keeps_its_grade():
    records = [
        {"carrier": "basic", "shape": b64_shape("A" * 65)},
        *_stored(CLOUD_TOKEN),
    ]

    assert [h[2].split(":")[0] for h in _b64_carrier_hits({"b64_carriers": records})] == ["basic"]
