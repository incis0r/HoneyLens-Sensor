#!/usr/bin/env python3
"""Guard for the text-rules registry split (Phase 2 / T8).

`classification/text_rules.py` was split so the individual `_add(...)` rule
definitions live in the per-family `classification/rules/` package behind a
registry, while `text_rules.py` stays a stable façade. These tests pin the
invariant: the fully-assembled rule set and the façade surface are unchanged.

The golden snapshot (`tests/data/text_rules_snapshot.json`) is the frozen
`(attack_type, name, pattern, flags)` multiset captured before the split. The
matcher in `attack_classifier.py` collects *all* hits (no first-match break),
so rule ordering is irrelevant — identity is the sorted multiset.
"""

import json
import pathlib

from honeylens.classification import text_rules as t

_SNAPSHOT = pathlib.Path(__file__).with_name("data") / "text_rules_snapshot.json"


def _current():
    return sorted([a, n, rx.pattern, rx.flags] for a, n, rx in t._RULES)


def test_rule_set_matches_golden_snapshot():
    """Every rule (type, name, pattern, compiled flags) is preserved exactly."""
    golden = json.loads(_SNAPSHOT.read_text())
    current = _current()
    assert current == golden, (
        f"rule set drifted from the golden snapshot "
        f"(golden={len(golden)} current={len(current)}). "
        "If this change is intentional, regenerate "
        "tests/data/text_rules_snapshot.json."
    )


def test_rule_count_and_names():
    # 777 since 2026-12-13: +9 SENSITIVE_FILE config/secret shapes the fleet received
    # unlabelled (`config_htpasswd`, `config_dotnet_appsettings`, `config_npmrc`,
    # `config_gitlab_ci`, `ssh_private_key_file`, `config_magento_env_php`,
    # `config_rails_database_yaml`, `config_symfony_parameters_yaml`, `config_anthropic_api_key`),
    # measured over 7d on all eight sensors while diagnosing the unlabelled external volume on
    # the sharepoint/netscaler decoys. Baseline persona recon (`GET /`, favicon, robots) is left
    # unlabelled by design -- expected honeypot noise, not a threat signal. Each boundary has a
    # test. See tests/test_sensitive_file_secret_sweep.py.
    #
    # 768 since 2026-12-11: +1 `iis_path_equivalence` (IIS_PATH_EQUIV_ATTEMPT), the
    # CVE-2026-105519 canonicalisation-bypass class -- a COMPLETE overlong-UTF8 encoding of . / \
    # or an NTFS ADS token (::$DATA). Keys on the anomaly token, not the target path, so it
    # generalises to the perimeter. Measured ITW 2026-12-11: two external sources on sensor-b
    # netscaler hunting .env with `/..%c0%af.env` etc. over 7d; the overlong slash fell through
    # unlabelled because lfi_encoded_traversal catches the dot only and calls it LFI. Attempt-level
    # (honeypot has no response status). Our own PatchWatch scanner's UA, baseline-404 paths and
    # truncated overlong fragments are deliberately excluded. See tests/test_iis_path_equivalence.py.
    #
    # 767 since 2026-12-10: +1 for NemesIIS (CVE-2026-142748), the pre-auth ASP.NET line-pragma
    # directive-breakout RCE that opened on the fleet 2026-12-09 (PoC day) and reached 1919/378/219
    # events on sensor-c/sensor-a/sensor-b in the first four days. One pattern
    # (`nemesiis_directive_breakout`) under the single attack type `CVE_2026_142748` (the Suricata
    # spelling, so the campaign stays one hunt). It was briefly registered a second time under a
    # `NEMESIIS` codename, but the classifier dedups by rule name so the duplicate never emitted --
    # removed 2026-12-10 (see classifier-dedups-by-rule-name). Correct label existed only in Suricata
    # on sensor-a+sensor-b; sensor-c's 1919 fell to LFI/(none). See tests/test_nemesiis_classification.py.
    #
    # 766 since 2026-12-07 (later): +3 for the agentic-frameworks sheet §11, scoped to what the
    # fleet actually sees (§0): +2 AGENT_TOOLING (`opencode_numasec_agent`,
    # `agent_constraint_leak_ua`) in agent_tooling.py, +1 WEBSHELL_CHECKIN
    # (`cyberstrikeai_webshell_c2`) in implant.py. The two ARTEX rules were also extended in place
    # (CamelCase ArtEx*, the PROBE_I marker) -- same names, so no count change from that.
    #
    # 763 since 2026-12-07: +2 ARTEX_AGENT (`artex_self_named_object`, `artexv_command_marker`) --
    # an informational tag for an agentic tool that names itself on the wire, graded `info` so it
    # rides beside the real verdict and never raises it. See
    # tests/test_artex_agent_classification.py and the ARTEX IOC sheet §9.
    #
    # 761 since 2026-12-06: +1 `c3pool_installer_paste_159403` (CRYPTOMINING) -- the bare
    # `curl … | bash` delivery line of a miner pod named nothing that says miner; and
    # `xmrig_pool_or_wallet` now reads `c3pool` as a word, not only the pool's host name.
    # See tests/test_miner_delivery_line_is_labelled.py.
    #
    # 760 since 2026-12-05: `smart_home_attack` (typed IOT_ATTACK, matched SMTP user names
    # containing `nest` and nothing else) replaced by four SMART_HOME_RECON and four
    # SMART_HOME_ATTACK rules. Three rules bounded in the same change, count unchanged:
    # `sqli_classic_tautology`, `claude_lfi_bash_history_traversal`,
    # `claude_lfi_encoded_passwd_traversal`. See tests/test_smart_home_rules.py.
    #
    # 753 since 2026-12-03 (later the same day): `struts_ognl_injection`, found by the dry run
    # of the targeted re-derivation. See tests/test_separator_fetch_url_is_rce.py.
    #
    # 752 since 2026-12-03: `rce_separator_fetch_url` -- a command separator, a fetch tool and
    # a URL in a query string, the router injection that matched nothing after the narrowing
    # of 11-27. See tests/test_separator_fetch_url_is_rce.py.
    #
    # 751 since 2026-11-27: +3. `rce_url_pipe_shell` and `cron_line_fetches_url` -> RCE, so a
    # download-and-execute line is labelled whatever the fetch tool is called (the Redis cron
    # lines: `wget` 12 of 12, `curl` 0 of 12, the kit's renamed tools 0 of 24), and
    # `php2shell_session_file_include` -> PHP2SHELL for the include stage (0 of 120 labelled).
    # Narrowed in the same change, count unchanged: `rce_curl_pipe`, `rce_wget_pipe`,
    # `router_default_creds`, `java_ysoserial_gadgets`. See
    # tests/test_rules_narrowed_2026_11_27.py.
    #
    # 748 since 2026-11-24: +8 for Check Point requests (portal, Gaia, management API, CPM,
    # CVE-2024-24919) and the Chisel-server probe, which reached decoys of other products on six
    # sensors and were unlabelled almost everywhere (tests/test_checkpoint_classification.py).
    # 740 since 2026-11-19: +6 for the config-and-secret harvest the fleet actually receives
    # and the GlobalProtect portal. Measured over 30 days on all eight sensors, our own
    # validation sources and RFC1918 excluded: 2,763 rows from the six shapes, 2,267 of them
    # (82%) with no verdict at all. Five share SENSITIVE_FILE with `.env` -- `application.yml`
    # IS the `application.properties` the registry already covered, one serialisation apart --
    # and the sixth closes an asymmetry rather than adding a family: the Cisco portal rule is
    # generic, so `/+CSCOE+/` earns VPN_RECON everywhere, while `/global-protect/` earned it on
    # exactly one sensor, from the PAN-OS decoy's own decoy-scoped verdict.
    # 734 since 2026-11-18 (evening): +5 for the other carriers that hand attacker Base64 to
    # `java.util.Base64.getDecoder()` pre-auth, after the PoC's F4/F5 narrowed what is
    # reachable and the fleet census said where the traffic is -- NTLM/Negotiate is 168 rows
    # from 68 sources against 16 Bearer-JWT rows. Two `fires_65` rules (the only shape F5
    # measured as firing), the NTLM sweep, padding in a Bearer value, and illegal padding on
    # any header carrier. SAML is graded from the decoded shape instead, because its padding
    # arrives percent-encoded.
    # 729 since 2026-11-18: +2 for CVE-2026-114938 ("Java4Shell"), which arrives as an
    # `Authorization: Basic` blob that cannot be Base64 — the over-write happens inside
    # `java.util.Base64.decode` while it rejects the input, and Tomcat/Jetty hand it the
    # attacker's blob before authenticating anyone. Measured 2026-11-18: `31.76.87.52` sent the
    # probe ladder to four sensors and every row that carried the blob was filed as
    # `CREDENTIAL`, because `cred_basic_auth_header` matches any Basic header and nothing looked
    # at the blob. Two rules, not one: the 65- and 129-character shapes can reach the VBMI
    # intrinsic and the 5-character rung cannot, and severity is what separates them.
    # See tests/test_java4shell_basic_auth_classification.py.
    #
    # Unchanged at 727 on 2026-11-09, but `react_server_action_header` moved from
    # REACT_SERVER_ACTION to SCANNER: the token named a technology 75% of its rows never
    # touched (3,584 of 4,766 over 30 days were a sweeper spraying `Next-Action` at SharePoint,
    # phpinfo and `.env` paths). Nothing emits REACT_SERVER_ACTION now; its severity and MITRE
    # entries stay for the stored rows. See tests/test_react2shell_classification.py.
    #
    # 727 since 2026-11-08 (evening): +5 for the four shapes that matched NOTHING in the whole
    # registry -- not the family verdict, not even `SCANNER` -- while the neighbouring shapes
    # (`GET /.env`, `GET /.git/config`) matched three rules plus `SCANNER`. Measured scope over
    # 30 days on the reachable fleet: 3,605 candidate rows, 3,288 with no verdict at all.
    # `aws_cli_credentials_file` + `aws_beanstalk_dockerrun` in `rules/web_injection.py` (the
    # AWS CLI credential pair, which `lfi_sensitive_config` never listed),
    # `thinkphp_invokefunction` + `thinkphp_invokefunction_exec` in the same module (two rungs,
    # because 56 of 57 captured query strings invoke `md5`, the published capability check), and
    # `docker_api_remote_list` in `rules/cloud_container.py` (graded one rung below the
    # family default; a bare GET must not read like a cluster compromise).
    # See tests/test_credential_and_framework_gaps.py.
    #
    # 722 since 2026-11-08: +3 in `rules/cms.py`, for the surfaces the new CMS decoy baits.
    # All three had measured traffic and no verdict beyond `SCANNER`: `/wp-content/debug.log`
    # (34 requests / 25 sources, CVE-2024-44000 leaks a live session cookie),
    # `/wp-content/upgrade/` (25 / 6, the window CVE-2026-119977 lives in) and the REST batch
    # endpoint (238 / 9, the CVE-2026-63030 chain). The batch rule accepts both spellings
    # because `wordpress_content_enum` only takes `rest_route=/wp/`, so the pretty form was
    # labelled and the query form was not for the same request against the same API.
    # See tests/test_cms_decoy.py and src/honeylens/honeypots/honeypot_cms.py.
    #
    # 719 since 2026-11-08: +4 in a new `rules/proxy_relay.py`, for the HTTP `CONNECT` family.
    # It was the largest unlabelled family in the fleet and the classifier had no rule for the
    # method at all: 12,197 requests from 207 sources over 30 days on the public sensor,
    # 11,622 of them (95%) with no verdict, roughly eleven times the unlabelled WordPress
    # traffic on the same host. Four rules rather than one because the decoys write two
    # different payload shapes (a request line, and `honeypot-http`'s JSON summary — a rule
    # matching only the first missed 1,188 rows), because `CONNECT /` names no authority to
    # match, and because the reachability surveys are separable by name and must not read like
    # the botnet beside them. See tests/test_open_proxy_relay_verdicts.py and
    # the internal IOC sheet for the open-proxy relay family.
    #
    # 715 since 2026-11-05: +1 smtp_auth_offer (SMTP_PROBE, info). `mqtt_command_injection`'s
    # pattern changed in the same pass — it matched any JSON object with a `command` key, which
    # is the shape our own command-protocol decoys write, and filed 261,531 rows as IOT_ATTACK
    # including `QUIT` and `RSET`. Removing that label would have left the 63,730 `AUTH LOGIN`
    # rows unnamed. See tests/test_verdict_naming_smtp_and_smb.py.
    #
    # 714 since 2026-11-05: +14 from B4d, the indicators the IOC sheets recommended and nothing
    # implemented — the Outlaw/dota3 dropper and its XMRig pool and wallet, Spring4Shell's
    # classLoader primitive, a webshell being WRITTEN (not probed), a code-execution API, MCP
    # transport and handshake discovery, the Citrix traversal family, tRPC and better-auth
    # routes, `X-Custom-IP-Authorization`, self-contradicting CDN provenance, and the PHP2Shell
    # `t[]` repetition spray. See tests/test_carried_indicator_bundle.py.
    #
    # 700 since 2026-11-05: +1 phpunit_eval_stdin_probe (RECON). It exists because fixing
    # `redis_dangerous_cmd` — whose case-insensitive `EVAL` matched the word in
    # `eval-stdin.php` and filed 57 of 4,000 sampled rows on sensor-b as a Redis attack — left the
    # CVE-2017-9841 probe with no verdict at all. Two more patterns changed in the same pass:
    # `rate_limit_bypass_headers` and `rate_limit_bypass_origin` now test the CLAIMED VALUE
    # instead of the presence of a header our own edge sets. See
    # tests/test_proxy_header_claims.py.
    #
    # 699 since 2026-11-05: +4 implant check-in in a new `rules/implant.py` —
    # webshell_checkin_known_path and webshell_checkin_hex_path_shell_body (WEBSHELL_CHECKIN),
    # webshell_hex_key_header (WEBSHELL_KEY) and shell_host_profiling_chain (HOST_PROFILING).
    # The `/k7f3a9` beacon carried a bare `RCE` on every row: right in class, silent about the
    # three-hourly check-in it was. A new subject file because getting in and polling something
    # you already own are different acts. See tests/test_webshell_checkin_beacon.py and
    # the internal IOC sheet for the k7f3a9 webshell beacon.
    #
    # 695 since 2026-11-05: +2 AndroxGh0st in `rules/scanners.py` — androxgh0st_probe_body
    # (ANDROXGH0ST, the twenty-byte constant) and androxgh0st_named_token (RECON, the name
    # anywhere, a weaker claim). 1,402 rows over 30 days across four sensors, every one with
    # an empty attack_types. See tests/test_androxgh0st_verdict.py and
    # the internal IOC sheet for AndroxGh0st.
    #
    # 693 since 2026-11-05: +6 React2Shell / Node execution in `rules/web_injection.py` —
    # react_server_action_header (the kit's footprint; SCANNER since 2026-11-09, see below),
    # react2shell_proto_pollution and react2shell_eval_oracle_arith (CVE_2025_55182),
    # node_child_process_require and node_sync_command_exec (RCE) and
    # node_reverse_shell_connect (C2). Measured over 14 days: 313 decoy bodies carried the
    # pollution key and not one was labelled, including the 2026-11-03 reverse shell to
    # 91.92.40.12:12323 — see tests/test_react2shell_classification.py and
    # the internal IOC sheet for React2Shell (CVE-2025-55182). The same change made header rules reachable on
    # a decoy row at all, which is why node2shell_brotli_request_body's pattern moved.
    #
    # 687 since 2026-11-05: +6 WordPress in a new `rules/cms.py` — wordpress_content_enum,
    # wordpress_plugin_probe, wordpress_admin_probe (WORDPRESS_RECON) and
    # wordpress_login_attempt, wordpress_xmlrpc_multicall, wordpress_config_exposure
    # (WORDPRESS_CRED). There was no WordPress verdict in this registry at all: scanners.py
    # lists wp-admin|wp-login|wp-config|xmlrpc.php inside the generic scan_vuln_paths pattern
    # and never mentions wp-json or wp-content, so the REST API and every plugin path matched
    # nothing. Measured unlabelled WordPress-shaped requests: sensor-b 3,690 of 6,305 (58%),
    # sensor-a 4,739 of 13,513 (35%), sensor-c 917 of 2,159 (42%), sensor-e 56 of 117 (48%).
    # A new subject file because this is a product, not a scanner fingerprint or an
    # injection. See tests/test_wordpress_verdicts.py.
    #
    # 681 since 2026-11-04: +2 Kubernetes Secrets by breadth —
    # k8s_secrets_cluster_wide (`/api/v1/secrets`, critical) and k8s_secrets_namespace_list
    # (`/api/v1/namespaces/<ns>/secrets`, high). Measured: 84 cluster-wide requests on sensor-a
    # and 107 on sensor-b, every one labelled and not one of those labels saying "secrets" —
    # k8s_secret_read needs `/secrets/` with a trailing slash, so it only matched a single
    # named secret. Not port-gated, because 45% of the rows arrived on ports where
    # `_detect_k8s_attack` returns early. See tests/test_k8s_secrets_verdicts.py.
    #
    # 679 since 2026-11-04: -1 k8s_etcd_keys, moved out of this registry and into
    # `binary_detectors._detect_k8s_attack`. Here it was an ungated regex
    # (`/v2/keys/registry|/v3/kv/range`) and so put an etcd verdict on any port at all —
    # measured firing for `/v3/kv/range` on :9999. Every etcd rule now sits in one block
    # gated on :2379/:2380, and the rule keeps only the registry prefix, because
    # `k8s_etcd_kv_read` covers a plain range. See tests/test_etcd_verdicts.py.
    #
    # 680 since 2026-11-01: +1 node2shell_brotli_request_body -> NODE2SHELL, the request-body
    # `Content-Encoding: br` that CVE-2026-111497 needs (Express 5 + body-parser 2 inflate it by
    # default). Paired with the hp_express decoy: without a Node surface the fleet's zero was a
    # statement about our bait, not the traffic. The attack_type is NOT the CVE -- a compressed
    # body is the precondition, not evidence the decoder went out of bounds. Measured
    # false-positive rate over the whole retention window: zero rows fleet-wide carry a
    # Brotli-encoded body, against 18,300/15,600/2,122 rows on sensor-a/sensor-b/sensor-c that merely
    # declare `Accept-Encoding: ...br`.
    #
    # 679 since 2026-10-30: +1 php2shell_upload_progress_exhaustion -> CVE_2026_109618. The
    # identifier had lived in this codebase only inside comments, so the half of the pair that
    # does not execute code had no verdict and could not be hunted: on sensor-a, 85.11.167.243's
    # 62,929-byte padded body (user-agent `php2shell-109618`) and 94.154.43.7's ten bodies with
    # a 240-deep nested array field were all stored as a bare PHP2SHELL.
    #
    # 678 since 2026-10-26: +3 PHP2Shell, the session.upload_progress pair
    # CVE-2026-109618/109619 (php2shell_upload_progress_rce -> CVE_2026_109619;
    # php2shell_upload_progress_field and php2shell_tool_user_agent -> PHP2SHELL).
    # Measured cause: of 94 rows carrying this vector on the fleet, 14 were named for it and
    # all 14 came from Suricata on one sensor; 20 were labelled NGINX_CVE_2026_42533 by the
    # nginx decoy's own >16 KB overflow indicator, 13 as bare RCE,PHP and 35 as nothing.
    # Detection existed per-host and in no shared place. See
    # tests/test_php2shell_classification.py and the PHP2Shell review of 26 October §4.
    #
    # 675 since 2026-10-04: +1 Citrix NetScaler CVE-2026-88771 pre-auth command injection
    # (citrix_cve_2026_88771_pitboss_cmdi, APPLIANCE_EXPLOIT) — the watchTowr PoC's
    # pitboss/NSPPE log-poisoning IOC, given to the central classifier. See
    # tests/test_cisco_webvpn_classification.py.
    #
    # 674 since 2026-09-07: the 670 below plus the Cisco SSL-VPN *GET* surface —
    # cisco_webvpn_portal_probe, cisco_anyconnect_oem_customization (VPN_RECON),
    # cisco_cve_2020_3452_file_read (APPLIANCE_EXPLOIT) and
    # cisco_webvpn_credentials_in_query (CREDENTIAL). The earlier AnyConnect rules
    # all keyed on a POSTed body, so `GET /+CSCOE+/logon.html` matched nothing and was
    # being filed as AI_DETECTED, PANOS_PROBE or FORTI_PROBE depending on which decoy
    # answered. See tests/test_cisco_webvpn_classification.py.
    #
    # 670 since 2026-08-27: +3 Cisco AnyConnect (VPN_RECON), then +12 from the August
    # rule review — Ivanti x2, PAN-OS CVE-2024-3400, Spring x2, fastjson, and six
    # LLM/provider-credential rules. See tests/test_new_signatures_aug_review.py.
    assert len(t._RULES) == 777
    names = [n for _, n, _ in t._RULES]
    # 777 rules, 775 distinct names (two MQTT names repeat -- intentional; the former third
    # repeat, `nemesiis_directive_breakout` under a NEMESIIS codename, was removed 2026-12-10)
    assert len(set(names)) == 775


def test_facade_surface_intact():
    """text_rules.py must keep exporting the symbols its consumers import."""
    for name, expected_len in [
        ("_ICS_PORTS", 15),
        ("_HTTP_PORTS", 16),  # +20080, the CMS decoy (bound 1:1)
        ("_K8S_PORTS", 10),
        ("_ICS_PORT_CONTEXT_RULES", 18),
        ("_HTTP_EXCLUDED_RULES", 93),
        ("_BINARY_PROTOCOLS", 45),
        ("_PLAINTEXT_PROTOCOLS", 15),
        ("_ENCRYPTED_PROTOCOLS", 14),
    ]:
        obj = getattr(t, name)
        assert len(obj) == expected_len, f"{name} changed size"
    assert isinstance(t._CUSTOM_RULE_NAMES, set)
    for fn in ("reload_custom_rules", "get_custom_rule_names", "is_custom_rule"):
        assert callable(getattr(t, fn)), f"{fn} missing"


if __name__ == "__main__":
    import pytest

    pytest.main([__file__, "-v"])
