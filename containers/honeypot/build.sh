#!/usr/bin/env bash
# Builds honeypot images from the manifest: all of them or the named ones.
#   containers/honeypot/build.sh            # all
#   containers/honeypot/build.sh modbus ssh # selected
# Variables: CONTAINER (podman), REGISTRY (localhost), TAG (latest), HP_BIN (honeylens-hp)
set -euo pipefail
cd "$(dirname "$0")/../.."
CONTAINER=${CONTAINER:-podman}
REGISTRY=${REGISTRY:-localhost}
TAG=${TAG:-latest}
HP_BIN=${HP_BIN:-.venv/bin/honeylens-hp}

if [ $# -gt 0 ]; then
    names="$*"
else
    # Every manifest entry (honeypots and support services like stage-fetcher) plus the Tor
    # proxy, which is not a manifest entry and has its own Containerfile.
    names="$("$HP_BIN" --list | awk 'NR>1 {print $1}') tor"
fi
for name in $names; do
    echo "== $name"
    if [ "$name" = "tor" ]; then
        # Not a HoneyLens image: a plain Tor daemon, egress for the stage-fetcher. Its context is
        # containers/tor, not the repo root: the root .containerignore excludes containers/, which
        # would filter torrc out of a root-context build.
        "$CONTAINER" build -q -f containers/tor/Containerfile \
            -t "$REGISTRY/honeylens/tor:$TAG" containers/tor
    else
        "$CONTAINER" build -q -f containers/honeypot/Containerfile --build-arg "HONEYPOT=$name" \
            -t "$REGISTRY/honeylens/hp-$name:$TAG" .
    fi
done
