"""The prebuilt eBPF object in the tree was built from the source next to it.

`stack_deception.bpf.o` is a binary that a sensor loads as root with `tc`; nobody reads it in
review. What is reviewed is `stack_deception.bpf.c`. The build (containers/ebpf/build.sh)
records the SHA-256 of the source it compiled; this test fails when the source is edited
without rebuilding the object, so the two cannot drift apart unnoticed.
"""

from __future__ import annotations

import hashlib
import pathlib

EBPF = pathlib.Path(__file__).resolve().parent.parent / "src" / "honeylens" / "ebpf"


def test_the_object_was_built_from_this_source():
    source = (EBPF / "stack_deception.bpf.c").read_bytes()
    recorded = (EBPF / "stack_deception.bpf.o.source-sha256").read_text().split()[0]
    assert hashlib.sha256(source).hexdigest() == recorded, (
        "stack_deception.bpf.c changed: rebuild the object with containers/ebpf/build.sh"
    )


def test_the_object_is_an_ebpf_elf():
    blob = (EBPF / "stack_deception.bpf.o").read_bytes()
    assert blob[:4] == b"\x7fELF" and blob[4] == 2, "not a 64-bit ELF object"
    assert int.from_bytes(blob[18:20], "little") == 247, "not an eBPF (EM_BPF) object"
    for section in (b"tc/ingress", b"tc/egress", b"license"):
        assert section in blob
