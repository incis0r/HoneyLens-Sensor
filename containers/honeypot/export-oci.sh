#!/usr/bin/env bash
# Exports the honeypot images as ONE OCI layout (out/images) plus a digest list.
#   containers/honeypot/export-oci.sh            # all
#   containers/honeypot/export-oci.sh modbus ssh # selected
# Variables: CONTAINER (podman), REGISTRY (localhost), TAG (latest), EXPORT_OUT (out)
# Output:
#   out/images/            OCI layout: hp-<name> for every decoy, plus runtime-base (the shared stage)
#   out/image-digests.txt  "<name> sha256:<manifest digest>", sorted — what honeylens.setup.images checks
# Refuses to run when out/images exists: a layout that is appended to keeps stale images in it.
# The images are built from `git archive HEAD` in a temporary directory, never from the
# working tree: that would also carry what git ignores but COPY src still copies
# (__pycache__/, *.egg-info/) and uncommitted edits. So the layout records HEAD as the source
# revision (index.json annotation org.opencontainers.image.revision,
# packaging/layout_revision.py), and that is true by construction; uncommitted changes are
# not built (a warning names them). Needs a git checkout. EXPORT_OUT overrides out/.
# packaging/build.sh refuses to package images of another revision than the one it builds.
# Measured: run end to end on 2026-11-21 (Rocky 9.8, podman 5.8.2). `podman pull oci:<layout>:hp-<name>`
# yields an image whose ID is the manifest's CONFIG digest, while `podman image inspect .Digest` is NOT
# the layout's manifest digest. So a consumer must verify the layout's blobs and compare the pulled
# image ID with the config digest, not .Digest with the digest list.
set -euo pipefail
cd "$(dirname "$0")/../.."
CONTAINER=${CONTAINER:-podman}
REGISTRY=${REGISTRY:-localhost}
TAG=${TAG:-latest}
OUT=${EXPORT_OUT:-out}
LAYOUT=$OUT/images
DIGESTS=$OUT/image-digests.txt

if [ -e "$LAYOUT" ]; then
    echo "export-oci: $LAYOUT already exists; remove it first" >&2
    exit 1
fi


# A failed run must neither block the next one nor leave a partial digest list behind.
ok=0
context=""
cleanup() {
    rm -f "$DIGESTS.tmp"
    [ -n "$context" ] && rm -rf -- "$context"
    if [ "$ok" != 1 ]; then
        rm -rf "$LAYOUT" "$DIGESTS"
    fi
}
trap cleanup EXIT

mkdir -p "$OUT"

# What the Containerfile copies in: these decide whether the images are the commit's code.
if ! git rev-parse --git-dir >/dev/null 2>&1; then
    echo "export-oci: not a git checkout; the images are built from a commit" >&2
    exit 1
fi
revision=$(git rev-parse HEAD)
if [ -n "$(git status --porcelain --untracked-files=all)" ]; then
    echo "export-oci: WARNING uncommitted changes are NOT in the images; building $revision" >&2
fi
context=$(mktemp -d)
git archive --format=tar "$revision" | tar -xf - -C "$context"

# The default decoy list is the archived commit's manifest, not a working-tree venv's (which
# may be stale or carry an uncommitted manifest change). The manifest is stdlib-only.
if [ $# -gt 0 ]; then
    names="$*"
else
    names=$(python3 -I -c 'import sys; sys.path.insert(0, sys.argv[1])
from honeylens.honeypots.manifest import HONEYPOTS
print("\n".join(hp.name for hp in HONEYPOTS))' "$context/src")
    echo "decoys from the manifest of $revision: $(printf '%s\n' "$names" | grep -c .)"
fi
if [ -z "${names// }" ]; then
    echo "export-oci: no honeypot names (the manifest is empty?)" >&2
    exit 1
fi

echo "== runtime-base"
"$CONTAINER" build -q -f "$context/containers/honeypot/Containerfile" --target runtime-base \
    -t "$REGISTRY/honeylens/runtime-base:$TAG" "$context"
"$CONTAINER" push "$REGISTRY/honeylens/runtime-base:$TAG" "oci:$LAYOUT:runtime-base"

for name in $names; do
    echo "== $name"
    "$CONTAINER" build -q -f "$context/containers/honeypot/Containerfile" \
        --build-arg "HONEYPOT=$name" -t "$REGISTRY/honeylens/hp-$name:$TAG" "$context"
    "$CONTAINER" push "$REGISTRY/honeylens/hp-$name:$TAG" "oci:$LAYOUT:hp-$name"
done

# The split into two packages rests on one premise: every hp-* image starts with exactly the
# runtime-base layers. Check it, or shared layers would land in the per-release package 45 times.
# Then write the digest list (to a temp name, moved into place only on success).
python3 - "$LAYOUT" > "$DIGESTS.tmp" <<'PY'
import json
import sys

layout = sys.argv[1]
REF = "org.opencontainers.image.ref.name"


def blob(digest):
    return json.load(open(f"{layout}/blobs/{digest.replace(':', '/')}"))


def manifest(ref, digest):
    """The image manifest behind a ref; an index must hold exactly one."""
    doc = blob(digest)
    if "manifests" in doc:
        if len(doc["manifests"]) != 1:
            sys.exit(f"export-oci: {ref} is an index with {len(doc['manifests'])} manifests, expected 1")
        return manifest(ref, doc["manifests"][0]["digest"])
    return doc


refs = {}
for entry in json.load(open(f"{layout}/index.json"))["manifests"]:
    name = entry.get("annotations", {}).get(REF, "")
    if name in refs:
        sys.exit(f"export-oci: two refs named {name}")
    refs[name] = entry["digest"]
base = [layer["digest"] for layer in manifest("runtime-base", refs["runtime-base"])["layers"]]
lines = []
for ref, digest in sorted(refs.items()):
    if not ref.startswith("hp-"):
        continue
    layers = [layer["digest"] for layer in manifest(ref, digest)["layers"]]
    if layers[: len(base)] != base:
        sys.exit(f"export-oci: {ref} does not start with the runtime-base layers")
    lines.append(f"{ref[3:]} {digest}")
if not lines:
    sys.exit("export-oci: no hp-* image in the layout")
print("\n".join(sorted(lines)))
PY
mv "$DIGESTS.tmp" "$DIGESTS"
python3 -I "$context/packaging/layout_revision.py" stamp "$LAYOUT" "$revision"
echo "recorded revision $revision in $LAYOUT/index.json"
ok=1
echo "wrote $DIGESTS ($(wc -l < "$DIGESTS" | tr -d " ") images)"
