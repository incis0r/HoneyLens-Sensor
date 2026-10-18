#!/usr/bin/env bash
# Compiles src/honeylens/ebpf/*.bpf.c into ELF objects next to their sources.
#   containers/ebpf/build.sh
# Variables: CONTAINER (podman), IMAGE (localhost/honeylens/ebpf-build:latest)
#
# The objects are committed. A sensor loads them with `tc`; it has no compiler. After changing
# a .bpf.c run this and commit the object with it — tests/test_stack_deception_object.py
# refuses an object whose recorded source hash is not the source's.
set -euo pipefail

# Build in the container, never on a workstation. clang writes the source path it was given
# into the object's DWARF and BTF; in the container that is `/src/<file>`, on a developer's
# machine it is their home directory. Every text check of the release gate skips binaries,
# so only tests/test_public_release_gate.py and the gate's binary check would notice.
cd "$(dirname "$0")/../.."
CONTAINER=${CONTAINER:-podman}
IMAGE=${IMAGE:-localhost/honeylens/ebpf-build:latest}

"$CONTAINER" build -q -f containers/ebpf/Containerfile -t "$IMAGE" containers/ebpf >/dev/null
for src in src/honeylens/ebpf/*.bpf.c; do
    obj="${src%.c}.o"
    echo "== $src"
    "$CONTAINER" run --rm -v "$PWD/src/honeylens/ebpf:/src:Z" "$IMAGE" \
        clang -O2 -g -Wall -Werror -target bpf -D__TARGET_ARCH_x86 \
        -c "/src/$(basename "$src")" -o "/src/$(basename "$obj")"
    "$CONTAINER" run --rm -v "$PWD/src/honeylens/ebpf:/src:Z" "$IMAGE" \
        llvm-strip -g "/src/$(basename "$obj")" 2>/dev/null || true
    sha256sum "$src" | cut -d' ' -f1 > "${obj}.source-sha256"
    ls -l "$obj"
done
