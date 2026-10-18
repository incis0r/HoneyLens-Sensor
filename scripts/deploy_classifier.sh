#!/bin/bash
# Host-side classifier/tooling deploy. Runs ON a sensor via the operator's own
# fleet driver (e.g. `fleet.sh "scripts/deploy_classifier.sh <args>" <hosts...>`,
# which pipes this to `bash -s`), AFTER the driver has streamed
# `git archive <sha> src/honeylens` into `~/hl-deploy-<sha>.tar`.
#
# It is a pure classifier/tooling change path: extract the Python tree (and the
# COPY into site-packages that shadows it on COPY-mode installs), smoke-prove the
# importable classifier BEFORE any restart, then restart only the already-active
# ingest/api units so the rule set is re-imported. NO image build, no decoy restart.
# Keeps a one-time backup so a bad extract is recoverable.
#
# Host inventory lives in the operator's driver, never here, so this script is safe
# for the public-release tree. It reads no credential file and prints no secret.
#
# Forwarded positional args (bash -s sees them as $1, $2, ...):
#   $1  SHA         required  the commit the tarball was cut from; names ~/hl-deploy-<SHA>.tar
#   $2  RULE_FLOOR  required  minimum len(_RULES) the extracted tree must carry. This is a
#                             FLOOR (>=), never equality: a host may load extra local rules via
#                             HONEYLENS_ENV_FILE (get_custom_rule_names), and `==` would
#                             false-STALE such a host even though the shipped rule is live. The
#                             floor only guards against a truncated or corrupt extract.
#   $3..$N  TYPE:NAME ...  optional  each (attack_type, rule_name) pair that THIS deploy ships
#                             and must be live. Presence in _RULES is the real liveness proof;
#                             severity is read back so a rule registered without a grade also
#                             trips STALE. Give the pairs you are deploying; give none to deploy
#                             a tooling-only change gated on the floor alone.
#
# Example (operator driver):
#   put.sh a6454a0 sensor-a sensor-b sensor-c
#   fleet.sh "scripts/deploy_classifier.sh a6454a0 768 CVE_2026_142748:nemesiis_directive_breakout" sensor-a sensor-b sensor-c
set -u
export LC_ALL=C
cd /

SHA="${1:-}"
FLOOR="${2:-}"
[ -n "$SHA" ] && [ -n "$FLOOR" ] || { echo "  usage: deploy_classifier.sh <SHA> <RULE_FLOOR> [TYPE:NAME ...]"; exit 2; }
case "$FLOOR" in *[!0-9]*|'') echo "  RULE_FLOOR must be an integer, got '$FLOOR'"; exit 2;; esac
shift 2
RULES="$*"   # space-separated TYPE:NAME tokens, possibly empty

F=$HOME/hl-deploy-$SHA.tar
[ -s "$F" ] || { echo "  no tarball ($F) - stream 'git archive $SHA src/honeylens' there first"; exit 1; }

# Owner/path detection: the stack runs either as the operator's own account or as `sensor`.
if sudo -n -u sensor test -d /home/sensor/sensor-1.0 2>/dev/null; then O=sensor; else O=$(id -un); fi
H=$(getent passwd "$O" | cut -d: -f6)
U=$(id -u "$O")
T=$H/sensor-1.0
run() {
  if [ "$O" = "$(id -un)" ]; then env XDG_RUNTIME_DIR=/run/user/"$U" "$@"
  else sudo -n -u "$O" env XDG_RUNTIME_DIR=/run/user/"$U" "$@"; fi
}

run test -d "$T/src/honeylens" || { echo "  tree missing at $T/src/honeylens"; exit 1; }
free_kb=$(df -k "$H" | awk 'NR==2{print $4}')
[ "$free_kb" -gt 1000000 ] || { echo "  less than 1 GB free on $H"; exit 1; }

# One-time backup of what the extract overwrites (idempotent).
BK=$H/deploy-backups/$(date +%Y%m%d)-$SHA
run mkdir -p "$BK"
run test -e "$BK/src-honeylens.tgz" || run tar -czf "$BK/src-honeylens.tgz" -C "$T" src/honeylens
SP=$(run bash -c "ls -d $T/.venv/lib/python3*/site-packages/honeylens 2>/dev/null" | head -1)
if [ -n "$SP" ]; then
  run test -e "$BK/site-packages-honeylens.tgz" || run tar -czf "$BK/site-packages-honeylens.tgz" -C "$(dirname "$SP")" honeylens
fi

# 1. Install: TREE first, then the COPY that shadows it in site-packages.
run tar -xf - -C "$T" < "$F" || { echo "  EXTRACT FAILED"; exit 1; }
[ -n "$SP" ] && run cp -a "$T/src/honeylens/." "$SP/" 2>/dev/null
echo "  mode: $([ -n "$SP" ] && echo COPY || echo TREE)  backup: ${BK#"$H"/}"

# 2. Smoke from the IMPORTABLE code, before any restart: the tree imports, the registry carries
#    at least the floor, and every shipped rule is present (and gradeable). alarm() bounds a
#    pathological import. Prints host-code=NEW only when all of that holds.
chk=$(run env HONEYLENS_ENV_FILE="$H/honeylens-state/.env" RULES="$RULES" FLOOR="$FLOOR" "$T/.venv/bin/python" -P -c '
import os, signal
signal.alarm(60)
from honeylens.classification import text_rules as t
from honeylens.classification.scoring import get_severity
from honeylens.tools import backfill_rule_profile as _b  # import-closure guard
present = {(a, n) for a, n, _p in t._RULES}
ok = len(t._RULES) >= int(os.environ["FLOOR"])
for tok in os.environ["RULES"].split():
    ty, _, nm = tok.partition(":")
    ok = ok and (ty, nm) in present and bool(get_severity(ty, nm))
print("host-code=" + ("NEW" if ok else "STALE"),
      "rules=" + str(len(t._RULES)),
      "from=" + ("site-packages" if "site-packages" in t.__file__ else "tree"))
' 2>&1 | tail -1)
echo "  $chk"
case "$chk" in *host-code=NEW*) ;; *) echo "  HOST CODE NOT LIVE - stopping before any restart"; exit 1;; esac

# 3. Restart only the already-active ingest/api units so _RULES is re-imported.
units=$(run systemctl --user list-units 'honeylens-ingest*.service' 'honeylens-api*.service' --no-legend --state=active 2>/dev/null | awk '{print $1}')
for u in $units; do run systemctl --user restart "$u"; done
sleep 6
printf '  host services restarted:'
for u in $units; do printf ' %s=%s' "${u%.service}" "$(run systemctl --user is-active "$u")"; done
printf '\n'

# Report genuinely failed units. `activating` is NOT listed: the vendor-ingest units
# (suricata/fortigate/paloalto) are Type=oneshot with an infinite start timeout, so they sit in
# `activating:start` by design while they run - flagging it produces false alarms.
echo "  failed: $(run systemctl --user list-units 'hp-*' 'honeylens-*' --no-legend --all 2>/dev/null | awk '$3=="failed"{print $1}' | tr '\n' ' ')"
rm -f "$F"
echo CLASSIFIER_DEPLOY_DONE
