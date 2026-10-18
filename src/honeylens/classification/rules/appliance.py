"""Text attack-detection rules — group: appliance.

Auto-relocated from classification/text_rules.py (Phase 2 / T8). The rule
literals are verbatim; edit rules here, not in the façade.
"""

import re


def register(add):
    add(
        "FORTI_ATTACK",
        "forti_cve_2022_40684",
        r"Forwarded:\s*.*for\s*=\s*(127\.0\.0\.1|localhost|::1)",
        re.IGNORECASE,
    )

    # The header alone is not FortiOS: until 2026-11-25 this was any loopback
    # `X-Forwarded-For`, and 4,871 of the 4,907 FORTI_ATTACK rows on the SharePoint decoy were
    # one secrets-file sweep that sends it. The bypass is the header on the REST API; the
    # loopback claim by itself keeps `rate_limit_bypass_xff`. The request line comes first
    # and the gap is bounded, so the scan restarts only where `/api/v2/` occurs.
    add(
        "FORTI_ATTACK",
        "forti_cve_2022_40684_xff",
        r"/api/v2/[\s\S]{0,4096}?X-Forwarded-For:\s*(127\.0\.0\.1|localhost)",
        re.IGNORECASE,
    )

    add("FORTI_ATTACK", "forti_cve_2023_27997", r"/remote/hostcheck_validate")

    add("FORTI_ATTACK", "forti_cve_2023_27997_lang", r"/remote/fgt_lang")

    add(
        "FORTI_ATTACK",
        "forti_cve_2024_21762",
        r"/api/v2/cmdb/.*Content-Length:\s*[1-9]\d{4,}",
        re.IGNORECASE,
    )

    add(
        "FORTI_ATTACK",
        "fortiweb_cve_2025_64446_authbypass",
        r"/api/v2\.0/user/local\.add|\.\./\.\./mkey",
    )

    add(
        "FORTI_ATTACK",
        "fortiweb_cve_2025_64446_backup_upload",
        r"/api/v2\.0/system/maintenance/backup",
    )

    add("FORTI_ATTACK", "fortiweb_cve_2025_64446_rce_trigger", r"\bpwned\.dat\b")

    add("FORTI_ATTACK", "forti_api_status", r"/api/v2/monitor/system/status")

    add("FORTI_ATTACK", "forti_api_admin", r"/api/v2/cmdb/system/admin")

    add("FORTI_ATTACK", "forti_api_config_backup", r"/api/v2/monitor/system/config/backup")

    add("FORTI_ATTACK", "forti_api_firmware", r"/api/v2/monitor/system/firmware")

    add("FORTI_ATTACK", "forti_api_firewall", r"/api/v2/cmdb/firewall/policy")

    add("FORTI_ATTACK", "forti_logincheck", r"/logincheck.*secretkey=")

    add("FORTI_ATTACK", "forti_ng_login", r"/ng/login")

    add("FORTI_ATTACK", "forti_sslvpn_login", r"/remote/login")

    add("FORTI_ATTACK", "forti_sslvpn_logincheck", r"/remote/logincheck.*credential=")

    add("FORTI_ATTACK", "forti_sslvpn_info", r"/remote/info")

    add(
        "FORTI_ATTACK",
        "forti_scanner_nuclei",
        r"nuclei.*fortigate|fortigate.*nuclei",
        re.IGNORECASE,
    )

    add(
        "FORTI_ATTACK",
        "forti_scanner_exploit",
        r"(CVE-2022-40684|CVE-2023-27997|CVE-2024-21762)",
        re.IGNORECASE,
    )

    # ---- Ivanti Connect Secure / Policy Secure -------------------------------
    # CVE-2023-46805 (auth bypass) chained into CVE-2024-21887 (command injection):
    # the request traverses out of an unauthenticated endpoint to reach an
    # authenticated one. The traversal is the signal — the endpoint alone is normal.
    #
    # The review proposed also matching `/api/v1/cav/client/status/pathTraversal`.
    # That literal is a description of the flaw, not traffic; a rule containing it
    # would match nothing, which is the defect the `payload =~` rules had.
    add(
        "APPLIANCE_EXPLOIT",
        "ivanti_ics_auth_bypass_traversal",
        r"/api/v1/(?:totp/user-backup-code|license/keys-status|system/maintenance)"
        r"[^\s]*(?:\.\./|%2e%2e)",
        re.IGNORECASE,
    )

    # CVE-2024-21893 — SSRF in the SAML component.
    add(
        "APPLIANCE_EXPLOIT",
        "ivanti_ics_saml_ssrf",
        r"/dana-ws/saml(?:20|sso|ecp)\.ws",
        re.IGNORECASE,
    )

    # ---- Palo Alto PAN-OS GlobalProtect --------------------------------------
    # CVE-2024-3400: the payload rides in the SESSID cookie as a traversal that
    # creates a file under the web root. Both halves are required — a hipreport
    # request with an ordinary session id is normal GlobalProtect traffic.
    add(
        "APPLIANCE_EXPLOIT",
        "panos_cve_2024_3400_hipreport_sessid",
        r"(?is)/ssl-vpn/hipreport\.esp.{0,400}?SESSID\s*=\s*[^\r\n;]*" r"(?:\.\./|\.\.%2f|%2e%2e)",
        re.IGNORECASE,
    )

    # ---- Cisco AnyConnect / ASA SSL-VPN --------------------------------------
    # A tunnel-group enumeration campaign has been posting AnyConnect `auth-init`
    # handshakes at :8443 since 2026-08-08 — ~25 000 events on alternating days from
    # 200-400 sources — and matched nothing at all until the request body was being
    # stored. These rules key on the body and the client identity, never on the
    # request's shape: `POST / body_len≈700` describes the campaign perfectly today
    # and would describe half the internet tomorrow.

    # The handshake itself. Anchored on the element AND its client attribute, so the
    # bare phrase "config-auth" in prose cannot trigger it.
    add(
        "VPN_RECON",
        "cisco_anyconnect_auth_init",
        r"<config-auth\b[^>]*\bclient\s*=\s*[\"']vpn[\"']",
        re.IGNORECASE,
    )

    # The tell the operator did not think about. AnyConnect reports the endpoint's own
    # MAC; this kit generates six random bytes and never masks bit 0 of the first
    # octet, which marks a *multicast* address. No NIC can own one, so ~half the
    # campaign's clients announce hardware that cannot exist. The second hex digit
    # carries that bit — odd means multicast. Kept anchored inside <mac-address> so a
    # multicast address in an ARP or DHCP capture is not mistaken for this.
    add(
        "VPN_RECON",
        "cisco_anyconnect_forged_mac",
        r"<mac-address\b[^>]*>\s*[0-9a-f][13579bdf](?:[:-][0-9a-f]{2}){5}\s*<",
        re.IGNORECASE,
    )

    # One pinned 2018 build across every source IP. Cisco's supported client is
    # "Cisco Secure Client 5.x"; an AnyConnect 4.x UA arriving unsolicited at a decoy
    # is the kit, not a user. Bounded to 3.x/4.x so 5.x never matches.
    add(
        "VPN_RECON",
        "cisco_anyconnect_legacy_client",
        r"\bAnyConnect\b(?:\s+\w+)?\s+[34]\.\d+\.\d+",
        re.IGNORECASE,
    )

    # The GET surface. Every rule above keys on a POSTed body, so a plain
    # `GET /+CSCOE+/logon.html` — the first thing any ASA scanner asks for — matched
    # nothing and was left to whatever else happened to fire. On our sensors it came
    # back as AI_DETECTED, as PANOS_PROBE when it landed on the PAN-OS decoy, as
    # FORTI_PROBE on the FortiGate one, and most often as nothing at all.
    #
    # `+` is a regex quantifier, so the literal plus signs must be escaped; scanners
    # also send them percent-encoded, hence the alternation.
    #
    # Anchored on the *directory*, not on a list of filenames. `/+CSCOE+/`, `/+CSCOU+/`,
    # `/+CSCOT+/` and `/+webvpn+/` exist on no other vendor's appliance, so anything
    # requested beneath them is a Cisco request — which is what makes attribution from
    # the path alone defensible. Enumerating filenames instead left gaps that only
    # surfaced in the data: `/+CSCOU+/csco_logo.gif`, which scanners fetch to fingerprint
    # an ASA, was still landing as PANOS_PROBE and FORTI_PROBE.
    add(
        "VPN_RECON",
        "cisco_webvpn_portal_probe",
        r"/(?:\+|%2b)(?:CSCOE|CSCOU|CSCOT|webvpn)(?:\+|%2b)/[^\s\"'<>]*",
        re.IGNORECASE,
    )

    # The PAN-OS twin of the rule above, and the asymmetry it closes is the finding. The Cisco
    # rule is deliberately generic, so a scanner mapping an ASA earns VPN_RECON on every
    # sensor. GlobalProtect earned it on exactly one: `sensor-f`, from the PAN-OS decoy's own
    # `PANOS_*` verdict — which is decoy-scoped by design, since `classify_event_row` takes no
    # `source` and so no rule here can be. Measured 2026-11-19 over 30 days: 84 rows from 61
    # sources, and 60 of the 84 had no verdict at all. sensor-f's single row is the only labelled
    # one on the fleet, and it is labelled for a reason that does not travel.
    #
    # `/global-protect/` is Palo Alto's portal namespace and no other vendor's, which is the
    # same argument that makes `/+CSCOE+/` safe to key on by directory: what is requested
    # beneath it is a PAN-OS request. Enumerating filenames is what left the Cisco gaps that
    # only surfaced in the data, so this does not repeat it — `login.esp`, `getconfig.esp` and
    # `portal/css/login.css` all arrive, and the last is how a scanner fingerprints the build.
    #
    # The trailing hyphen in the directory is load-bearing: without it `/global/protection.html`
    # and `/global-protection/` would earn an appliance verdict.
    #
    # Recon, not exploitation: these are bare GETs for a portal page from scanner ranges.
    # Anything that reaches the authentication handler has its own rules above.
    add(
        "VPN_RECON",
        "vpn_globalprotect_portal",
        r"/global-protect/[^\s\"'<>]*",
        re.IGNORECASE,
    )

    # AnyConnect's OEM-customization endpoint, requested by the real client during a
    # normal profile fetch — on its own this is reconnaissance, not exploitation.
    add(
        "VPN_RECON",
        "cisco_anyconnect_oem_customization",
        r"/(?:\+|%2b)CSCOT(?:\+|%2b)/oem-customization\b",
        re.IGNORECASE,
    )

    # Credentials pushed into the WebVPN portal via the URL rather than a form body.
    # The POST form is already covered; the GET variant was left to an AI rule that
    # filed it as AI_DETECTED — a label that says a rule fired and nothing else. A
    # password crossing the wire in a query string is a credential event whichever verb
    # carries it.
    add(
        "CREDENTIAL",
        "cisco_webvpn_credentials_in_query",
        r"/(?:\+|%2b)?webvpn(?:\+|%2b)?/index\.html\?[^\s\"']{0,200}?"
        r"username=[^&\s]{1,64}&[^\s\"']{0,120}?password=",
        re.IGNORECASE,
    )

    # CVE-2020-3452 — unauthenticated arbitrary file read in the ASA/FTD WebVPN
    # translation-table and oem-customization handlers. Kept apart from the recon rules
    # and given the exploit class deliberately: a traversal in `platform`,
    # `resource-type` or `lang` is an attempt to read a file off the appliance, not a
    # scanner noting that a portal exists. Anchored on a +CSCOT+/+CSCOE+ path, so a
    # traversal anywhere else belongs to somebody else's rule.
    # The traversal is the *whole* value, not a prefix of a longer path: the requests we
    # see carry `platform=..&resource-type=..`, and the translation-table variant carries
    # `lang=../`. An earlier version required a slash after the dots and matched neither.
    add(
        "APPLIANCE_EXPLOIT",
        "cisco_cve_2020_3452_file_read",
        r"/(?:\+|%2b)CSCO[TE](?:\+|%2b)/(?:translation-table|oem-customization)"
        r"[^\s\"']{0,300}?[?&](?:platform|resource-type|lang|name)="
        r"(?:\.\.|%2e%2e)(?:[/\\&]|%2f|[\s\"']|$)",
        re.IGNORECASE,
    )

    # ---- Citrix NetScaler ADC / Gateway --------------------------------------
    # CVE-2026-88771 — pre-auth command injection to RCE. The exploit (watchTowr PoC,
    # Sina Kheirkhah) poisons the pitboss/NSPPE log channel through the `login` field of
    # POST /nf/auth/doAuthentication.do with a value shaped like a genuine NSPPE crash line
    # so the log processor later picks the injected command up:
    #   login=pitboss PPE unexpectedly died NSPPE;<command>;# X   (also URL-encoded)
    # The honeypot_netscaler decoy already flags this on its own; this gives the central
    # classifier the same IOC so it lands in attack_patterns/MITRE and survives backfill.
    # Anchored on the invariant tell — the pitboss…NSPPE log line followed by a command
    # separator — which no benign Gateway login carries. `;` appears raw or as %3b.
    add(
        "APPLIANCE_EXPLOIT",
        "citrix_cve_2026_88771_pitboss_cmdi",
        r"pitboss[^\r\n]{0,120}NSPPE[^\r\n]{0,4}(?:;|%3b)",
        re.IGNORECASE,
    )

    # --- The Citrix traversal family --------------------------------------------------------
    #
    # The internal IOC sheet for NetScaler: five addresses in `91.196.152.0/24` plus `212.104.215.160`, one
    # request each, all inside 28 minutes across two sensors -- one scanner, rotating pool. They
    # ask for `/vpns/cfg/smb.conf` directly and through `/vpn/..` and
    # `/logon/LogonPoint/..`, and `/SDK/webLanguage` separately (33 events / 3 sources on
    # sensor-b). Those are CVE-2019-19781's own public checks.
    #
    # The rows carried `ns-path-traversal` / `LFI` / `SENSITIVE_FILE` -- indistinguishable from
    # a generic `/etc/passwd` attempt, which is the sheet's complaint. This names the family as
    # a behaviour rather than as the CVE: the paths are that CVE's checks, and they are also
    # just paths, so `CITRIX_TRAVERSAL` says what arrived without claiming what it achieved.
    # The traversal verdict is not taken away; this is an added row.
    add(
        "CITRIX_TRAVERSAL",
        "citrix_vpns_config_read",
        r"/vpns/(?:cfg/smb\.conf|portal/scripts/)",
        re.IGNORECASE,
    )

    add("CITRIX_TRAVERSAL", "citrix_sdk_weblanguage", r"/SDK/webLanguage", re.IGNORECASE)

    # --- Node-stack reconnaissance ----------------------------------------------------------
    #
    # The internal IOC sheet for NODE2SHELL §1c-§1d. The Express bait was found in 70 minutes, and 16 of 37
    # sources asked for `/api/trpc/settings.ai?batch=1&input=%7B%7D` within hours -- a
    # correctly-formed tRPC v10 batch call naming an AI-settings router, so that route is
    # already in whatever corpus these scanners work from. `/api/trpc` and
    # `/api/auth/get-session` were stored `(none)`: the sheet's recorded gap is that neither
    # gets a Node-specific label.
    #
    # LOW, because §1c says it plainly: this is reconnaissance, not the CVE the bait was built
    # for. `batch=1&input=` is tRPC's own query shape and `get-session` is better-auth /
    # NextAuth; a PHP or Java sweep asks for neither.
    add("NODE_RECON", "trpc_batch_probe", r"/api/trpc(?:/|\b)", re.IGNORECASE)

    add(
        "NODE_RECON",
        "better_auth_session_probe",
        r"/api/auth/(?:get-session|config)(?=[\s?/]|$)",
        re.IGNORECASE,
    )

    # Check Point. The fleet presents no Check Point product, so these requests land on
    # whichever decoy owns the port and, until 2026-11-24, took that decoy's verdict or none:
    # `/sslvpn/Login/Login` and `/Login/Login` on six sensors, unlabelled almost everywhere.
    # Recon unless the request names an action. The bare `/Login/Login` is matched in its
    # exact case and as a whole path: lower-case `/login/login` and `.../Login/Login-logo.png`
    # are other products' paths and arrive from other scanners.
    add("VPN_RECON", "checkpoint_sslvpn_portal_probe", r"/sslvpn/Login/Login\b")
    # Flags 0 on purpose: the registry's default is IGNORECASE, and with it this rule matched
    # the lower-case path it was written to exclude (15 of its first 47 rows).
    add("VPN_RECON", "checkpoint_portal_login_probe", r"(?:^|\s)/Login/Login(?=[\s?]|$)", 0)
    add("VPN_RECON", "checkpoint_gaia_portal_probe", r"/cgi-bin/login\.tcl\b")
    # The management API (`/web_api/<command>`), and the CPM service a SmartConsole talks to.
    add(
        "VPN_RECON",
        "checkpoint_mgmt_api_probe",
        r"/web_api/(?:v\d+(?:\.\d+)?/)?[a-z][a-z-]{2,40}(?=[\s?]|$)",
    )
    add("VPN_RECON", "checkpoint_cpm_service_probe", r"/cpmws/[A-Za-z]{3,40}\b")
    # `run-script` executes a shell script on the managed gateways: an action, not a probe.
    add(
        "RCE",
        "checkpoint_mgmt_api_run_script",
        r"/web_api/(?:v\d+(?:\.\d+)?/)?run-script(?=[\s?]|$)",
    )
    # CVE-2024-24919: file read through the gateway's client-download handler.
    add("LFI", "checkpoint_cve_2024_24919_mycrl", r"/clients/MyCRL\b")
    # A search for somebody's Chisel tunnel server: `GET /` asking for the tunnel's WebSocket
    # subprotocol. More than a dozen addresses on six decoys in a month, none with a verdict.
    add("SCANNER", "chisel_server_probe", r"Sec-WebSocket-Protocol:\s*chisel-v\d", re.IGNORECASE)
