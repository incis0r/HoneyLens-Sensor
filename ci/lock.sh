#!/usr/bin/env bash
# Phase 1 of the plan: the dependency locks on 3.12 in Rocky 9, with hashes, then pip-audit.
# Run INSIDE the container from ci/lock.Containerfile (make lock), not directly.
#
# Two locks, in this order:
#   requirements.txt       <- pyproject.toml [project] dependencies + requirements.in (floors).
#                             EXACTLY the package's runtime closure: decoy images install it whole.
#   requirements-host.txt  <- requirements-host.in, constrained by requirements.txt, so a package
#                             in both has one version. Host-only and optional additions.
# An existing lock is the starting point (pip-compile keeps its pins unless asked to upgrade), so
# a re-run moves no version that still satisfies the inputs.
set -euo pipefail

v=$(python3.12 -c 'import sys;print("%d.%d"%sys.version_info[:2])')
if [ "$v" != "3.12" ]; then
    echo "ERROR: container is on Python $v, expected 3.12" >&2
    exit 1
fi
echo "== interpreter: $(python3.12 -V) / $(. /etc/os-release && echo "$PRETTY_NAME")"

compile() {
    python3.12 -m piptools compile --generate-hashes --strip-extras --no-header "$@"
}

echo "== pip-compile pyproject.toml + requirements.in -> requirements.txt"
compile --output-file requirements.txt pyproject.toml requirements.in

echo "== pip-compile requirements-host.in (-c requirements.txt) -> requirements-host.txt"
compile --output-file requirements-host.txt requirements-host.in

echo "== pip-audit on both pinned locks"
mkdir -p out
for lock in requirements.txt requirements-host.txt; do
    python3.12 -m pip_audit --strict --require-hashes --requirement "$lock" \
        --format json --output "out/pip-audit-${lock%.txt}.json" --progress-spinner off
done
echo "== OK: locks have no known vulnerabilities, reports in out/pip-audit-requirements*.json"
