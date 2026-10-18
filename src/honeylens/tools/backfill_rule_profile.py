#!/usr/bin/env python3
"""backfill_rule_profile.py — label the history a newly added rule now covers.

`classification/rules/proxy_relay.py` added four rules on 2026-11-08 for the fleet's largest
unlabelled family: 12,197 HTTP `CONNECT` requests from 207 sources over 30 days on the public
sensor, 11,622 of them (95%) with no verdict at all. New rules only label new events, so this
pass is what makes the stored history agree with them.

**Additive, and that is the whole point.** The fleet already has a general tool for a rule
change -- `honeylens-auto-backfill`, which the nightly timer runs with `--apply` -- but it
reprocesses *every* event with `replace_patterns=True`, dropping pattern rows and clearing
tags it no longer derives. That is the right mode for a rule that was *tightened* and it is
the job whose first unattended run in that mode wiped decoy tags fleet-wide. This change
tightens nothing: it adds four rules and removes none, so the only history that needs
touching is the rows those four rules match. This tool writes `OPEN_PROXY_RELAY` beside
whatever a row already carries and deletes nothing, ever.

**It writes both halves.** A row whose `attack_types` names a verdict with no matching
`attack_patterns` row is the defect this project has already paid for twice, so the summary
column and the pattern rows are written in the same transaction or not at all.

**The rules decide, not a predicate written twice.** SQL narrows the candidates cheaply;
`classify_event_row` then says what each one is, so this tool cannot drift from the
classifier the way a hand-copied `WHERE` clause would.

    honeylens-backfill-rule-profile --list                            # the profiles
    honeylens-backfill-rule-profile open-proxy-relay                  # report, writes nothing
    honeylens-backfill-rule-profile open-proxy-relay --apply          # write
    honeylens-backfill-rule-profile wordpress-baits --apply --since-days 60

A **profile** is one rule addition: the rule names it introduced, and a cheap SQL predicate
that finds the rows those rules could possibly match. Adding a profile is how the next
additive rule change gets its history corrected; the alternative is the nightly authoritative
reprocess, which is right for a rule that was *tightened* and wrong for one that only adds.

Re-running is idempotent: a row already carrying the verdict is counted and skipped, and the
pattern insert is `ON CONFLICT DO NOTHING` against `idx_ap_event_type_rule` (migration 0012).
"""

from __future__ import annotations

import argparse
import logging
import sys
from dataclasses import dataclass

from honeylens.classification.attack_classifier import classify_event_row
from honeylens.classification.scoring import get_severity
from honeylens.database import db_cursor
from honeylens.sanitise import strip_nul

logger = logging.getLogger("backfill_rule_profile")


@dataclass(frozen=True)
class Profile:
    """One rule addition: what it introduced, and where its candidates live."""

    name: str
    rules: frozenset[str]
    slice_sql: str
    why: str


# One day at a time, bounded by the timestamp index. Every profile's SQL takes two parameters,
# the day offsets, and only has to be a cheap SUPERSET -- the rules decide what each candidate
# actually is, so the predicate can never drift from the classifier.
_BY_METHOD = """
    SELECT se.event_id, se.payload, se.protocol, se.metadata, se.attack_types
      FROM sensor_events se
     WHERE se.timestamp >= NOW() - (%s || ' days')::interval
       AND se.timestamp <  NOW() - (%s || ' days')::interval
       AND se.metadata->>'method' = %s
"""

_BY_PATH = """
    SELECT se.event_id, se.payload, se.protocol, se.metadata, se.attack_types
      FROM sensor_events se
     WHERE se.timestamp >= NOW() - (%s || ' days')::interval
       AND se.timestamp <  NOW() - (%s || ' days')::interval
       AND se.metadata ? 'path'
       AND (se.metadata->>'path' ILIKE ANY(%s) OR se.metadata->>'query' ILIKE ANY(%s))
"""

# A self-naming marker that can land in the request body (`payload`) or only in the stored
# header map / object name (`metadata`), on any path. There is no cheap structural narrowing for
# it -- the token appears in a User-Agent, a pod name, an etcd object or a command body -- so this
# is the one profile whose candidate sweep casts `metadata` to text unconditionally. It is a loose
# superset on purpose (it will also match `cleartext`); the `\b`-anchored rules decide what each
# candidate actually is. Expensive on a host with millions of rows: run it per host, a day at a
# time, and do not run it where the decoys see no traffic (prod is behind a client NAT).
_BY_MARKER = """
    SELECT se.event_id, se.payload, se.protocol, se.metadata, se.attack_types
      FROM sensor_events se
     WHERE se.timestamp >= NOW() - (%s || ' days')::interval
       AND se.timestamp <  NOW() - (%s || ' days')::interval
       AND (se.payload ILIKE ANY(%s) OR se.metadata::text ILIKE ANY(%s))
"""

# A decoy that writes its request into a named metadata field and sets no payload column: the
# honeypotng catch-all answers :1521 and stores the TNS connect in `connect_data`. Narrowed by
# `source` (and `connect_data` presence), so the cast is never needed; the ORACLE_TNS rules decide.
_BY_SOURCE_WITH_CONNECT_DATA = """
    SELECT se.event_id, se.payload, se.protocol, se.metadata, se.attack_types
      FROM sensor_events se
     WHERE se.timestamp >= NOW() - (%s || ' days')::interval
       AND se.timestamp <  NOW() - (%s || ' days')::interval
       AND se.source = %s
       AND se.metadata ? 'connect_data'
"""

# A path list, or a header that only shows in the stored header map. The header half is
# narrowed to `GET /`-shaped rows first, so the cast of `metadata` to text stays cheap.
_BY_PATH_OR_ROOT_HEADER = """
    SELECT se.event_id, se.payload, se.protocol, se.metadata, se.attack_types
      FROM sensor_events se
     WHERE se.timestamp >= NOW() - (%s || ' days')::interval
       AND se.timestamp <  NOW() - (%s || ' days')::interval
       AND se.metadata ? 'path'
       AND (se.metadata->>'path' ILIKE ANY(%s)
            OR (se.metadata->>'path' = '/' AND se.metadata::text ILIKE %s))
"""

PROFILES: dict[str, Profile] = {
    "open-proxy-relay": Profile(
        name="open-proxy-relay",
        rules=frozenset(
            {
                "open_proxy_connect_request",
                "open_proxy_connect_json",
                "open_proxy_connect_no_authority",
                "open_proxy_reachability_check",
            }
        ),
        slice_sql=_BY_METHOD,
        why=(
            "12,197 CONNECT requests from 207 sources in 30 days on the public sensor, "
            "11,622 of them with no verdict at all"
        ),
    ),
    "credential-and-framework-gaps": Profile(
        name="credential-and-framework-gaps",
        rules=frozenset(
            {
                "aws_cli_credentials_file",
                "aws_beanstalk_dockerrun",
                "thinkphp_invokefunction",
                "thinkphp_invokefunction_exec",
                "docker_api_remote_list",
            }
        ),
        slice_sql=_BY_PATH,
        why=(
            "four shapes that matched nothing in the whole registry -- not the family verdict, "
            "not even SCANNER -- while GET /.env beside them matched three rules plus SCANNER: "
            "3,605 candidate rows over 30 days on the reachable fleet, 3,288 with no verdict"
        ),
    ),
    "checkpoint-and-chisel": Profile(
        name="checkpoint-and-chisel",
        rules=frozenset(
            {
                "checkpoint_sslvpn_portal_probe",
                "checkpoint_portal_login_probe",
                "checkpoint_gaia_portal_probe",
                "checkpoint_mgmt_api_probe",
                "checkpoint_mgmt_api_run_script",
                "checkpoint_cpm_service_probe",
                "checkpoint_cve_2024_24919_mycrl",
                "chisel_server_probe",
            }
        ),
        slice_sql=_BY_PATH_OR_ROOT_HEADER,
        why=(
            "Check Point portal and management paths and the Chisel-server probe reached decoys "
            "of other products on six sensors, unlabelled almost everywhere (measured 2026-11-24)"
        ),
    ),
    "wordpress-baits": Profile(
        name="wordpress-baits",
        rules=frozenset(
            {
                "wordpress_debug_log_probe",
                "wordpress_upgrade_window_probe",
                "wordpress_rest_batch",
            }
        ),
        slice_sql=_BY_PATH,
        why=(
            "the surfaces the CMS decoy baits: 34 requests for wp-content/debug.log, 25 for "
            "wp-content/upgrade/ and 238 for the REST batch route, all labelled SCANNER and "
            "nothing else"
        ),
    ),
    "artex-agent": Profile(
        name="artex-agent",
        rules=frozenset(
            {
                "artex_self_named_object",
                "artexv_command_marker",
            }
        ),
        slice_sql=_BY_MARKER,
        why=(
            "the ARTEX_AGENT self-naming tag is informational and adds no verdict of its own, so "
            "the stored month must carry it where the tool left its name: artex/artx User-Agents, "
            "artex-probe/artex-c2 pod names, the ARTEXV2_ command marker (ARTEX IOC sheet §9). "
            "Candidate counts unmeasured on the fleet -- run per host and watch the day-slice cost"
        ),
    ),
    "oracle-tns-connect": Profile(
        name="oracle-tns-connect",
        rules=frozenset(
            {
                "lsnrctl_command",
                "oracle_create_user",
                "oracle_default_creds",
                "oracle_extproc_exploit",
                "oracle_file_access",
                "oracle_hash_extract",
                "oracle_java_exec",
                "oracle_network_access",
                "oracle_priv_escalation",
                "oracle_scheduler_exec",
                "oracle_sysdba_attempt",
                "tns_default_sid",
                "tns_listener_reload",
                "tns_listener_save_config",
                "tns_listener_stop",
                "tns_poison_register",
                "tns_scanner_nmap",
                "tns_scanner_odat",
                "tns_scanner_oscanner",
                "tns_scanner_tnscmd",
                "tns_service_name_enum",
                "tns_services_enum",
                "tns_sid_enum",
                "tns_status_enum",
                "tns_version_enum",
            }
        ),
        slice_sql=_BY_SOURCE_WITH_CONNECT_DATA,
        why=(
            "sensor-f answers :1521 with the honeypotng catch-all (protocol 'oracle'), which decodes "
            "the TNS connect into metadata['connect_data'] and sets no payload and no verdict, so "
            "the ORACLE_TNS rules never fired: 1,916 rows 100% unlabelled over 14 days "
            "(2026-12-08). classify_event_row now reads connect_data on a payloadless row (fix "
            "8daf35f), so this labels the descriptor-bearing connects. The dedicated hp_oracle "
            "self-verdicts ORACLE_SCAN and is deliberately NOT swept (this filters source="
            "honeypotng); bare connects with no descriptor carry no evidence and stay unlabelled."
        ),
    ),
    "agent-tooling": Profile(
        name="agent-tooling",
        rules=frozenset(
            {
                "opencode_numasec_agent",
                "agent_constraint_leak_ua",
            }
        ),
        slice_sql=_BY_MARKER,
        why=(
            "the AGENT_TOOLING self-naming tag is informational and adds no verdict of its own, so "
            "the stored month must carry it where the tool left its name. Fleet traffic measured "
            "2026-12-07: recon-read-only dominant (44x on one web-decoy sensor, present on every "
            "reachable sensor), opencode in both forms (opencode/<ver> and opencode-deployer) on "
            "several sensors, kubelet-anon-check and ctlplane-fingerprint seen too. The "
            "cyberstrikeai_webshell_c2 rule is NOT backfilled: "
            "it is forward-looking with zero fleet rows. Run per host; the sweep casts metadata to "
            "text, so watch the day-slice cost."
        ),
    ),
    "nemesiis": Profile(
        name="nemesiis",
        rules=frozenset({"nemesiis_directive_breakout"}),
        slice_sql=_BY_PATH,
        why=(
            "cd59c7a shipped the CVE_2026_142748/NEMESIIS rule but the stored campaign predates it: "
            "measured 2026-12-10 the SharePoint persona carried 2,577 sensor-c / 847 sensor-a / 583 sensor-b "
            "directive-breakout requests over 2 days, ~216 per host with no RCE verdict at all. The "
            "VB code rides the URL path (GET `/(X(A))/…#If P=0 … Shared Sub New …` and the POST "
            "`/_layouts/15/A…CompileAssemblyFromSource` form), so a path/query sweep finds the "
            "candidates; the rule decides. Run per host and watch the day-slice cost — the leading "
            "`%/(X(%` wildcard is an unindexable ILIKE."
        ),
    ),
    "iis-path-equiv": Profile(
        name="iis-path-equiv",
        rules=frozenset({"iis_path_equivalence"}),
        slice_sql=_BY_PATH,
        why=(
            "47b13a4 shipped the IIS_PATH_EQUIV_ATTEMPT rule (complete overlong-UTF8 . / \\ or an "
            "NTFS ADS token) but the stored traffic predates it: measured 2026-12-11, 84 external "
            "overlong events in retention across sensor-a/sensor-b/sensor-c/sensor-e/sensor-f/sensor-h "
            "(195.164.49.74/.71 hammering `/%c0%ae%c0%ae/.../etc/passwd` and `/..%c0%af.env`), all "
            "carrying LFI/SENSITIVE_FILE but no canonicalisation verdict. The token rides the URL "
            "path, so a path/query sweep finds the candidates; the rule decides. The overlong form "
            "survives in `payload` (the request line) even where metadata->>'path' is URL-decoded, "
            "so classify fires. Not run on sensor-d -- its only matches are our own PatchWatch PoC."
        ),
    ),
    "secret-file-sweep": Profile(
        name="secret-file-sweep",
        rules=frozenset(
            {
                "config_htpasswd",
                "config_dotnet_appsettings",
                "config_npmrc",
                "config_gitlab_ci",
                "ssh_private_key_file",
                "config_magento_env_php",
                "config_rails_database_yaml",
                "config_symfony_parameters_yaml",
                "config_anthropic_api_key",
            }
        ),
        slice_sql=_BY_PATH,
        why=(
            "web_injection.py added nine SENSITIVE_FILE rules on 2026-12-13 for the secret/config "
            "files the fleet received unlabelled (.htpasswd, appsettings.json, .npmrc, "
            ".gitlab-ci.yml, .ssh/id_*, Magento app/etc/env.php, database.yml, parameters.yml, "
            ".anthropic/config.json). Measured over 7d on all eight sensors: ~1.6k candidate rows, "
            "the large majority with no verdict. The shapes ride the URL path, so a path/query "
            "sweep finds the candidates and the nine rules decide. Run on the six sensors with "
            "stored hits (sensor-a, sensor-b, sensor-c, prod, sensor-e, sensor-h); sensor-d and sensor-f had none."
        ),
    ),
}

# The same list on both sides of the predicate: `path` carries the shape for the AWS, Docker and
# path-form ThinkPHP rows, `query` carries it for the ThinkPHP rows whose path is a bare
# `/index.php`. An earlier draft of this also listed `%function=%` and `%vars[0]=%` on the query
# side for the escalation rule, which anchors on those keys -- that was a mistake: every row in
# the store matching them also contains `invokefunction` (measured, 2 of 2), and `%function=%`
# alone would drag the whole query-string corpus through an unindexable ILIKE on every day slice.
# The open-proxy backfill already paid for that lesson with a QueryCanceled on prod.
_GAP_SHAPES: list = [
    [
        "%.aws/credential%",
        "%.aws/config%",
        "%.aws/sso%",
        "%dockerrun.aws.json%",
        "%containers/json%",
        "%images/json%",
        "%invokefunction%",
    ],
]
_GAP_SHAPES.append(_GAP_SHAPES[0])

_SLICE_ARGS: dict[str, list] = {
    "open-proxy-relay": ["CONNECT"],
    # Only the catch-all's rows. hp_oracle (same protocol "oracle") already self-verdicts
    # ORACLE_SCAN and is not this gap; filtering on source keeps it out.
    "oracle-tns-connect": ["honeypotng"],
    # Deliberately a superset of what the five rules match -- the rules decide, this only has to
    # find the candidates cheaply. Verified 2026-11-08 that `path OR query` is sufficient: of the
    # rows whose PAYLOAD mentions `invokefunction`, the path-or-query predicate finds 140/140 on
    # sensor-a, 127/127 on sensor-b, 44/44 on sensor-c, 16/16 on sensor-e and 25/25 on prod. The only rows it
    # misses fleet-wide are 11 on sensor-a where an HTTP scanner spoke HTTP at the SSH and Redis
    # ports, so the row carries no `path` key at all; those are already labelled `SSH_SCAN`.
    "credential-and-framework-gaps": _GAP_SHAPES,
    "checkpoint-and-chisel": [
        ["%/Login/Login%", "%/cgi-bin/login.tcl%", "%/web_api/%", "%/cpmws/%", "%/clients/MyCRL%"],
        "%chisel-v%",
    ],
    "wordpress-baits": [
        ["%/wp-content/debug.log%", "%/wp-content/upgrade%", "%/wp-json/batch/v%"],
        ["%rest_route=/batch/%"],
    ],
    # Both sides of the OR take the same two-marker list: `%artex%` also covers `artexv2`,
    # `%artx%` covers the `artx-` forms. A loose superset by design -- the rules' `\b` anchor
    # refuses `cleartext` and the other look-alikes the bare substring would pull in.
    "artex-agent": [
        ["%artex%", "%artx%"],
        ["%artex%", "%artx%"],
    ],
    # Same loose-superset design as artex-agent: the `\b`-anchored rules decide; this only finds
    # candidates cheaply. `%opencode%` covers both `opencode/<ver>` and `opencode-deployer`;
    # `%readonly%`/`%read-only%` cover the constraint-leak UAs (recon-read-only, hunt<n>-l7a-readonly,
    # and the parenthetical `(read-only GET)` suffix); the fingerprint UAs carry their own stems.
    "agent-tooling": [
        [
            "%opencode%",
            "%numasec%",
            "%recon-read-only%",
            "%l7a-readonly%",
            "%kubelet-anon-check%",
            "%ctlplane-fingerprint%",
        ],
        [
            "%opencode%",
            "%numasec%",
            "%recon-read-only%",
            "%l7a-readonly%",
            "%kubelet-anon-check%",
            "%ctlplane-fingerprint%",
        ],
    ],
    # Loose superset by design; the rule's markers decide. `%/(X(%` catches the universal
    # cookieless chain, `%#If P=0%`/`%Shared Sub New%` the directive breakout (incl. the POST
    # /_layouts form that has no /(X(), and the last two the webadmin and in-memory-compile forms.
    "nemesiis": [
        [
            "%/(X(%",
            "%#If P=0%",
            "%Shared Sub New%",
            "%aspnet_webadmin%",
            "%CompileAssemblyFromSource%",
        ],
        [
            "%/(X(%",
            "%#If P=0%",
            "%Shared Sub New%",
            "%aspnet_webadmin%",
            "%CompileAssemblyFromSource%",
        ],
    ],
    # Loose superset by design; the iis_path_equivalence rule decides. Literal `%` is an ILIKE
    # wildcard, so `%c0%ae%` matches any `c0…ae` -- it catches the complete overlong . / \ forms
    # (and more, which the rule drops), and `%::$%` the NTFS ADS token. Same list on both sides:
    # the token can ride the path or the query string.
    "iis-path-equiv": [
        ["%c0%ae%", "%c0%af%", "%c1%9c%", "%e0%80%a%", "%f0%80%80%a%", "%::$%"],
        ["%c0%ae%", "%c0%af%", "%c1%9c%", "%e0%80%a%", "%f0%80%80%a%", "%::$%"],
    ],
    # Loose superset by design; the nine config/secret rules decide. Each shape is specific
    # enough to stay off the whole-corpus ILIKE the open-proxy backfill got cancelled for. `_`
    # in `%.ssh/id_%` is a single-char ILIKE wildcard, which happily covers the literal
    # underscore in `id_ed25519`. Same list on both sides: a shape can ride path or query.
    "secret-file-sweep": [
        [
            "%htpasswd%",
            "%appsettings%json%",
            "%npmrc%",
            "%gitlab-ci%",
            "%.ssh/id_%",
            "%env.php%",
            "%database.y%ml%",
            "%parameters.y%ml%",
            "%anthropic/config%",
        ],
        [
            "%htpasswd%",
            "%appsettings%json%",
            "%npmrc%",
            "%gitlab-ci%",
            "%.ssh/id_%",
            "%env.php%",
            "%database.y%ml%",
            "%parameters.y%ml%",
            "%anthropic/config%",
        ],
    ],
}

_SLICE_TIMEOUT_MS = 120_000

_INSERT_PATTERN_SQL = """
    INSERT INTO attack_patterns (
        event_id, attack_type, rule_name, matched_text, severity, confidence
    )
    VALUES (%s, %s, %s, %s, %s, %s)
    ON CONFLICT DO NOTHING
"""

# `attack_types` is a comma-joined text column, so membership is a token test.
# `LIKE '%OPEN_PROXY_RELAY%'` would be wrong the day a longer label contains it. The new
# label is merged in, not appended: the column has one canonical order (code point, see
# `scoring.canonical_labels`), and an append would leave this tool as the writer that breaks it.
_UPDATE_TYPES_SQL = """
    UPDATE sensor_events
       SET attack_types = (
               SELECT string_agg(t, ',' ORDER BY t COLLATE "C")
                 FROM (SELECT DISTINCT t
                         FROM unnest(string_to_array(COALESCE(attack_types, ''), ',')
                                     || %s::text) AS t
                        WHERE t <> '') AS merged
           )
     WHERE event_id = %s
       AND NOT (%s = ANY(string_to_array(COALESCE(attack_types, ''), ',')))
"""


def _tokens(attack_types: str | None) -> set[str]:
    """`attack_types` as a set. The column is comma-joined text with no canonical order, so
    membership is a token test -- `LIKE '%X%'` is wrong the day a longer label contains X."""
    return {t.strip() for t in (attack_types or "").split(",") if t.strip()}


def backfill(
    profile: Profile, *, since_days: int, apply: bool, slice_args: list | None = None
) -> dict[str, int]:
    """Walk the window a day at a time and label the rows `profile`'s rules claim.

    The day slice is the unit of work and of recovery: it bounds each statement, and an
    interrupted run is simply a run that got partway, because re-running is idempotent -- a
    row already carrying a verdict is counted and its summary column left alone, while the
    pattern insert is `ON CONFLICT DO NOTHING` against `idx_ap_event_type_rule`.

    Additive only. A row keeps every verdict it already has; this adds the ones the new rules
    derive and removes nothing, which is the whole reason this exists instead of the
    authoritative reprocess.
    """
    args = slice_args if slice_args is not None else _SLICE_ARGS[profile.name]
    counts = {
        "slices": 0,
        "candidates": 0,
        "matched": 0,
        "already_tagged": 0,
        "types_written": 0,
        "patterns_written": 0,
    }
    for day in range(since_days, 0, -1):
        with db_cursor() as cur:
            cur.execute(f"SET LOCAL statement_timeout = '{_SLICE_TIMEOUT_MS}ms'")
            cur.execute(profile.slice_sql, (str(day), str(day - 1), *args))
            rows = cur.fetchall()
        counts["slices"] += 1
        counts["candidates"] += len(rows)

        for event_id, payload, protocol, metadata, attack_types in rows:
            # Only the rules this profile introduced. A row may already carry other verdicts
            # from rules that predate it, and those are none of this pass's business.
            hits = [
                (atype, rule, snippet)
                for atype, rule, snippet in classify_event_row(payload, protocol, metadata)
                if rule in profile.rules
            ]
            if not hits:
                continue
            counts["matched"] += 1
            have = _tokens(attack_types)
            wanted = {atype for atype, _rule, _snippet in hits}
            if wanted <= have:
                counts["already_tagged"] += 1
            if not apply:
                continue

            # One transaction per event: the summary column and its pattern rows land
            # together, or neither does.
            with db_cursor() as cur:
                for atype, rule, snippet in hits:
                    cur.execute(
                        _INSERT_PATTERN_SQL,
                        (
                            event_id,
                            atype,
                            rule,
                            strip_nul((snippet or "")[:500]),
                            get_severity(atype, rule),
                            "high",
                        ),
                    )
                    counts["patterns_written"] += cur.rowcount
                for atype in sorted(wanted - have):
                    cur.execute(_UPDATE_TYPES_SQL, (atype, event_id, atype))
                    counts["types_written"] += cur.rowcount
    return counts


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("profile", nargs="?", help="which rule addition to backfill")
    parser.add_argument("--list", action="store_true", help="print the profiles and exit")
    parser.add_argument("--apply", action="store_true", help="write (default is report only)")
    parser.add_argument("--dry-run", action="store_true", help="report only (the default)")
    parser.add_argument("--since-days", type=int, default=60, help="how far back to look")
    args = parser.parse_args()

    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
    if args.list or not args.profile:
        for name, prof in PROFILES.items():
            print(f"{name}\n    rules: {', '.join(sorted(prof.rules))}\n    why:   {prof.why}")
        return 0 if args.list else 2
    if args.profile not in PROFILES:
        logger.error("unknown profile %r; --list shows them", args.profile)
        return 2

    profile = PROFILES[args.profile]
    apply = args.apply and not args.dry_run
    counts = backfill(profile, since_days=args.since_days, apply=apply)
    logger.info(
        "%s [%s]: %d day slices, %d candidates, %d matched by the rules, %d already tagged, "
        "%d summary columns written, %d pattern rows written",
        "APPLIED" if apply else "DRY RUN (nothing written)",
        profile.name,
        counts["slices"],
        counts["candidates"],
        counts["matched"],
        counts["already_tagged"],
        counts["types_written"],
        counts["patterns_written"],
    )
    if not apply:
        logger.info("re-run with --apply to write")
    return 0


if __name__ == "__main__":
    sys.exit(main())
