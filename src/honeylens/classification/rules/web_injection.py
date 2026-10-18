"""Text attack-detection rules — group: web_injection.

Auto-relocated from classification/text_rules.py (Phase 2 / T8). The rule
literals are verbatim; edit rules here, not in the façade.
"""

import re


def register(add):
    add("SQLI", "sqli_union_select", r"union\s+(all\s+)?select\s")

    # Was `['\"]?\s*or\s+…`. The optional quote and whitespace in front of `or` decide nothing
    # in a search and made the rule quadratic on a run of spaces: every space was a place to
    # start, and each start read the rest of the run (8 kB of spaces: 1.6 s, measured
    # 2026-12-05). The same requests match.
    add("SQLI", "sqli_classic_tautology", r"or\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+")

    add("SQLI", "sqli_comment_terminate", r"['\"];\s*--")

    add(
        "SQLI",
        "sqli_stacked_query",
        r";\s*(select|insert|update|delete|drop|alter|create|exec|execute)\s",
    )

    add("SQLI", "sqli_sleep_benchmark", r"(sleep\s*\(\s*\d|benchmark\s*\(\s*\d|waitfor\s+delay)")

    add("SQLI", "sqli_information_schema", r"information_schema\.(tables|columns|schemata)")

    add(
        "SQLI",
        "sqli_extract_functions",
        r"(extractvalue|updatexml|load_file|into\s+(out|dump)file)\s*\(",
    )

    add("SQLI", "sqli_hex_concat", r"(concat|concat_ws|group_concat|char|chr|unhex|hex)\s*\(")

    add("SQLI", "sqli_logic_bypass", r"(having\s+\d|order\s+by\s+\d+--|group\s+by\s+\d+--)")

    add("SQLI", "sqli_mysql_comment_bypass", r"/\*!?\d*\s*(select|union|from|where|and|or)\b")

    add("SQLI", "sqli_pg_system_tables", r"(pg_catalog|pg_shadow|pg_user|pg_tables|pg_namespace)")

    add(
        "SQLI", "sqli_mssql_system", r"(sysobjects|syscolumns|xp_cmdshell|sp_executesql|openrowset)"
    )

    add("SQLI", "sqli_into_outfile", r"into\s+(out|dump)file\s")

    add("SQLI", "sqli_case_when", r"case\s+when\s+.*then\s")

    add("SQLI", "sqli_cast_convert", r"(cast|convert)\s*\(\s*\w+\s+as\s")

    add("XSS", "xss_script_tag", r"<\s*script[\s>]")

    add(
        "XSS",
        "xss_event_handler",
        r"\bon(error|load|click|mouseover|focus|blur|submit|change|"
        r"mouseout|mousemove|keyup|keydown|keypress|unload|resize|"
        r"abort|beforeunload|hashchange|pointerdown|animationend)\s*=",
    )

    add("XSS", "xss_javascript_proto", r"javascript\s*:")

    add("XSS", "xss_img_tag", r"<\s*img\b[^>]*\bon\w+\s*=")

    add("XSS", "xss_svg_tag", r"<\s*svg[\s/]")

    add("XSS", "xss_iframe_tag", r"<\s*iframe[\s>]")

    add("XSS", "xss_object_embed", r"<\s*(object|embed|applet)[\s>]")

    add("XSS", "xss_data_uri", r"data\s*:\s*(text/html|application/xhtml)")

    add(
        "XSS",
        "xss_expression_eval",
        r"(expression|eval|settimeout|setinterval|function|alert|"
        r"prompt|confirm|document\.(cookie|write|domain)|"
        r"window\.(location|open)|fromcharcode)\s*\(",
    )

    add("XSS", "xss_vbscript", r"vbscript\s*:")

    add("XSS", "xss_base64_inject", r"<[^>]+\bsrc\s*=\s*['\"]?\s*data:")

    add("LFI", "lfi_dotdot_slash", r"(\.\.[\\/]){2,}")

    add("LFI", "lfi_etc_passwd", r"/etc/(passwd|shadow|hosts|group|issue|motd|resolv\.conf)")

    add("LFI", "lfi_proc_self", r"/proc/(self|version|cmdline|environ)")

    add(
        "LFI",
        "lfi_windows_paths",
        r"(\\|/)windows(\\|/)(system32|win\.ini|boot\.ini|repair\\sam)",
        re.IGNORECASE,
    )

    add("LFI", "lfi_var_log", r"/var/log/(apache|nginx|syslog|auth\.log|messages|secure|mail)")

    add(
        "LFI",
        "lfi_null_byte",
        r"\.(php|asp|jsp|txt|html|inc|conf|ini|log|bak|old|orig|cfg)(%00|\x00)",
    )

    add("LFI", "lfi_encoded_traversal", r"(%2e%2e|%252e%252e|\.%00|%c0%ae|%c1%1c|%e0%80%ae)")

    # IIS path-equivalence / access-restriction bypass (the CVE-2026-105519 class). Keys on the
    # canonicalisation *token* that no conforming client emits, independent of the target path,
    # so it generalises to the perimeter: a COMPLETE overlong UTF-8 encoding of . / or \ (invalid
    # per RFC 3629 -- FP ~ 0; the classic IIS Unicode bytes, Nimda %c0%af, seen ITW hunting .env
    # on the netscaler decoy 2026-12-11), or an NTFS alternate-data-stream token (::$DATA /
    # ::$INDEX_ALLOCATION). A dedicated verdict rather than LFI: lfi_encoded_traversal catches the
    # overlong DOT only and calls it generic LFI, so the overlong SLASH fell through unlabelled.
    # Attempt-level: a honeypot captures only the request side (no response status), so it names
    # the try, not a confirmed bypass. TRUNCATED overlong fragments (%c0 / %e0%80 with no
    # completing continuation) are left out on purpose -- they bypass nothing and are an artefact
    # of our own PatchWatch sweep, not of any perimeter attack.
    #
    # The split-pointer source-disclosure form (the public dinosn PoC, confirmed full RCE via the
    # leaked machineKey -> ViewState): a raw backslash dot-dot in the QUERY, `?\..`, which the
    # pre-fix canonicaliser folds back into the path and resolves to the protected file served as
    # raw source. No conforming client emits a raw `\` in a request target, so FP ~ 0 (measured
    # 2026-12-13: 146 rows/7d fleet-wide, every one already a real IIS attack chained with
    # NemesIIS, zero on legit/unlabelled traffic). Keyed on the backslash-in-query token alone --
    # NOT on a bare `\..` (that collides with every backslash-LFI and the thousands of NemesIIS
    # VB-in-path payloads), and NOT on `<ext>/seg/..` (same NemesIIS collision, no clean cut).
    add(
        "IIS_PATH_EQUIV_ATTEMPT",
        "iis_path_equivalence",
        r"%c0%a[ef]|%c1%9c|%e0%80%a[ef]|%f0%80%80%a[ef]|::\$[a-z0-9_]{2,}|\?\\\.\.",
    )

    add("LFI", "lfi_php_filter", r"php://(filter|input|data|expect|fd)")

    add("LFI", "lfi_zip_wrapper", r"zip://[^\s&]+(\.(zip|phar|jar))?(%23|#)")

    add(
        "SENSITIVE_FILE",
        "lfi_sensitive_config",
        r"(wp-config\.php|\.htaccess|\.env|config\.php|web\.config|"
        r"application\.properties|settings\.py|\.git/config)",
    )

    # The AWS CLI credential pair, which the rule above does not cover and which nothing else
    # did either: measured 2026-11-08, `GET /.aws/config` and `GET /.aws/credentials` matched
    # NOTHING in the whole registry -- not SENSITIVE_FILE, not even SCANNER -- while
    # `GET /.env` matched three rules plus SCANNER. Roughly 2,000 rows over 30 days on four
    # sensors, the great majority with no verdict at all. The miss hid behind multi-path
    # sweepers: a scanner that asks for `.env` in the same run gets SENSITIVE_FILE from that
    # request, so the `.aws` rows beside it looked labelled in aggregate. The one actor that
    # asked for nothing else -- `103.215.74.112`, ~100 requests to a single path on each of
    # three sensors -- is what made it visible.
    #
    # `~/.aws/credentials` is a long-term access key and secret in cleartext; this belongs in
    # the same severity class as `.env` and for the same reason, so it shares the verdict
    # rather than taking a new one. Deliberately not anchored: the classifier scans `path` and
    # `query` as standalone targets, so an anchored `GET /` form would miss every decoy row
    # whose path lives in metadata rather than in the payload summary line. Matching the
    # suffix also covers the prefixed shapes actually observed -- `/root/.aws/credentials`,
    # `/home/ec2-user/.aws/credentials`, `/~/.aws/config`, `/@fs/root/.aws/credentials`,
    # `/s3/.aws/config` -- and `\b` lets `.bak`/`.old` variants through.
    #
    # `sso` is in because `~/.aws/sso/cache/*.json` holds the SSO access token, which is a
    # live credential and not a config file: 5 rows on two sensors over 30 days. Known and
    # deliberate gaps: `credentials_backup` (underscore is a word character, so `\b` rejects
    # it) and the Windows-slash `.aws\credentials` form -- both measured at zero rows.
    add(
        "SENSITIVE_FILE",
        "aws_cli_credentials_file",
        r"\.aws/(?:credentials|config|sso)\b",
        re.IGNORECASE,
    )

    # Elastic Beanstalk's deployment descriptor, observed in the same sweeps (52 rows, 46 of
    # them unlabelled). It carries the container image reference and the environment block, so
    # it discloses configuration rather than a key -- same verdict, same reasoning as `.env`.
    add(
        "SENSITIVE_FILE",
        "aws_beanstalk_dockerrun",
        r"Dockerrun\.aws\.json",
        re.IGNORECASE,
    )

    # The config-and-secret harvest the fleet actually receives, measured 2026-11-19 over 30
    # days on all eight sensors with our own validation sources and RFC1918 excluded. Found
    # while diagnosing sensor-e's SharePoint decoy, then re-measured fleet-wide because the
    # per-sensor view understated every one of them:
    #
    #     /database|backup|dump.sql    1,070 rows   119 srcs   880 unlabelled
    #     docker-compose.y(a)ml          764        207        615
    #     /secrets.json                  451        163        387
    #     /application.y(a)ml            273         82        226
    #     /.circleci/config.y(a)ml       121         67         99
    #
    # All five share `SENSITIVE_FILE` rather than taking a verdict of their own, each for the
    # reason `aws_cli_credentials_file` and `aws_beanstalk_dockerrun` share it:
    #
    # `application.yml` IS `application.properties`, which `lfi_sensitive_config` has covered
    # since the registry was written -- one serialisation apart, and the YAML spelling is the
    # one Spring Boot projects actually ship. Leaving it out was an oversight, not a judgement.
    #
    # The compose file and the CircleCI config disclose the deployment -- image references,
    # service topology, the registry credentials wired into them -- which is what
    # `Dockerrun.aws.json` discloses and why that rule is here. `secrets.json` is named for its
    # contents.
    #
    # A `.sql` dump at the web root is the data itself rather than a key or a config. It shares
    # the verdict because it is the asset `.env` is a step toward: grading the dump BELOW the
    # credential that reaches it would be backwards.
    #
    # Not anchored on `GET /`: the classifier scans `path` and `query` as standalone targets,
    # and on the sharepoint and netscaler decoys a request with a body replaces the payload
    # summary line, so the path lives only in metadata. An anchored form would miss those rows
    # entirely -- the same trap documented on `aws_cli_credentials_file`.
    #
    # Each boundary below is load-bearing and has a test:
    #  - `/applications.yaml` is a list of applications, not the Spring config. The `/` prefix
    #    and the absent plural keep it out.
    #  - `secrets\.json\b` rejects `/assets/secrets.jsonp`; `\.sql\b` rejects `/js/db.sqlite`
    #    while still admitting `/backup.sql.gz`, which is how a dump is served as often as not.
    #  - `/openapi.yaml`, `/swagger.yml` and `/sitemap.yml` are public API surface and stay
    #    unlabelled; naming the four config files instead of matching `\.ya?ml` is the whole
    #    reason those three are safe.
    add("SENSITIVE_FILE", "config_secrets_json", r"/secrets\.json\b", re.IGNORECASE)

    # `docker-compose.prod.yml` and `.override.yaml` are where the production values live, so
    # the optional middle segment is the point of the rule rather than generosity.
    add(
        "SENSITIVE_FILE",
        "config_compose_file",
        r"/docker-compose(?:\.[\w-]+)?\.ya?ml\b",
        re.IGNORECASE,
    )

    add(
        "SENSITIVE_FILE",
        "config_spring_application_yaml",
        r"/application\.ya?ml\b",
        re.IGNORECASE,
    )

    add(
        "SENSITIVE_FILE",
        "config_circleci_file",
        r"/\.circleci/config\.ya?ml\b",
        re.IGNORECASE,
    )

    add(
        "SENSITIVE_FILE",
        "db_dump_at_web_root",
        r"/(?:database|backup|dump|db)\.sql\b",
        re.IGNORECASE,
    )

    # Nine more secret/config-file shapes the fleet receives unlabelled, measured 2026-12-13 over
    # 7 days on all eight sensors with our own validation sources and RFC1918 excluded, while
    # diagnosing the unlabelled external volume on the sharepoint (16.1%) and netscaler decoys.
    # Baseline persona recon (`GET /`, favicon, robots, the decoy's login page) is deliberately
    # left unlabelled -- it is expected honeypot noise, not a threat signal; only the
    # secret-enumeration sweep earns a verdict.
    #
    #     shape                        rows   srcs   unlabelled
    #     appsettings(.env).json        ~450   ~90       ~343
    #     .ssh/id_{rsa,ed25519,...}     ~349   ~50       ~129  (rest already LFI via traversal)
    #     database.yml                  ~210   ~56       ~193
    #     parameters.yml                ~173   ~44       ~148
    #     .gitlab-ci.yml                ~132   ~50       ~118
    #     .htpasswd                     ~127   ~35       ~113
    #     .npmrc                        ~126   ~55       ~108
    #     /app/etc/env.php (Magento)     ~56   ~22        ~54
    #     .anthropic/config.json         ~25   ~19        ~25
    #
    # All share `SENSITIVE_FILE`, as the config group above does and for the same reason: each is
    # a credential (`.htpasswd` hashes, `.ssh/id_*` private keys, `.npmrc` registry token,
    # Magento `env.php` DB creds + crypt key, `appsettings.json`/`parameters.yml`/`database.yml`
    # connection strings, `.anthropic/config.json` an API key) or a deployment-config disclosure
    # (`.gitlab-ci.yml`, the twin of `.circleci/config.yml`). Bare GETs from scanner ranges; none
    # is an exploit and none gets a verdict that claims one. Not anchored on `GET /` -- the
    # classifier scans `path`/`query` standalone and the decoys carry the path in metadata when a
    # body replaces the summary line (the trap on `aws_cli_credentials_file`).
    #
    # Boundaries, each load-bearing and tested in tests/test_sensitive_file_secret_sweep.py:
    #  - `env.php` matches ONLY under Magento's `/app/etc/` path; a bare `/env.php` is an
    #    info-disclosure endpoint, not this file, and stays out.
    #  - `database.yml`/`parameters.yml` carry a leading `/`, so `/metadatabase.yml` and
    #    `/hyperparameters.yaml` do not match.
    #  - `/openapi.yaml`, `/swagger.yml` are public API surface and stay unlabelled -- naming the
    #    config files instead of matching `\.ya?ml` is why.
    add("SENSITIVE_FILE", "config_htpasswd", r"\.htpasswd\b", re.IGNORECASE)
    add(
        "SENSITIVE_FILE",
        "config_dotnet_appsettings",
        r"/appsettings(?:\.[\w-]+)?\.json\b",
        re.IGNORECASE,
    )
    add("SENSITIVE_FILE", "config_npmrc", r"\.npmrc\b", re.IGNORECASE)
    add("SENSITIVE_FILE", "config_gitlab_ci", r"/\.gitlab-ci\.ya?ml\b", re.IGNORECASE)
    add(
        "SENSITIVE_FILE",
        "ssh_private_key_file",
        r"\.ssh/id_(?:rsa|dsa|ecdsa|ed25519)\b",
        re.IGNORECASE,
    )
    add("SENSITIVE_FILE", "config_magento_env_php", r"/app/etc/env\.php\b", re.IGNORECASE)
    add("SENSITIVE_FILE", "config_rails_database_yaml", r"/database\.ya?ml\b", re.IGNORECASE)
    add("SENSITIVE_FILE", "config_symfony_parameters_yaml", r"/parameters\.ya?ml\b", re.IGNORECASE)
    add("SENSITIVE_FILE", "config_anthropic_api_key", r"\.anthropic/config\.json\b", re.IGNORECASE)

    add("LFI", "lfi_ssh_keys", r"\.(ssh|gnupg)/(authorized_keys|id_rsa|known_hosts)")

    add(
        "RFI",
        "rfi_url_param",
        r"(include|require|require_once|include_once)\s*\(\s*['\"]?https?://",
    )

    add("RFI", "rfi_url_in_param", r"[?&]\w+=https?://\S+\.(php|asp|jsp|txt|pl|cgi)")

    add("RFI", "rfi_ftp_url", r"[?&]\w+=ftp://")

    add("RCE", "rce_chain_cat_ls", r"[a-zA-Z0-9_\"')\]=]\s*[;|]\s*(cat|ls|dir)\s+[/\w\-\.]")

    add(
        "RCE",
        "rce_chain_id_whoami",
        r"[a-zA-Z0-9_\"')\]=]\s*[;|]\s*(id|whoami|uname|hostname|pwd)\s*[;&|$\n\r]",
    )

    add(
        "RCE",
        "rce_chain_network",
        r"[a-zA-Z0-9_\"')\]=]\s*[;|]\s*(wget|curl|nc|ncat|netcat|telnet|ssh|ftp)\s+\S",
    )

    add(
        "RCE",
        "rce_chain_shell",
        r"[a-zA-Z0-9_\"')\]=]\s*[;|]\s*(bash|sh|zsh|ksh|csh|dash|fish)\s+[\-/\w]",
    )

    add(
        "RCE",
        "rce_chain_python",
        r"[a-zA-Z0-9_\"')\]=]\s*[;|]\s*(python[23]?|perl|ruby|php|node)\s+[\-/\w]",
    )

    add(
        "RCE",
        "rce_chain_dangerous",
        r"[a-zA-Z0-9_\"')\]=]\s*[;|]\s*(rm|chmod|chown|kill|pkill|reboot|shutdown|"
        r"useradd|userdel|passwd|mkfifo|mknod)\s+[\-/\w]",
    )

    add(
        "RCE",
        "rce_chain_admin",
        r"[a-zA-Z0-9_\"')\]=]\s*[;|]\s*(sudo|su|crontab|at|systemctl|service)\s+\S",
    )

    add("RCE", "rce_base64_pipe_shell", r"base64\s+(-d|--decode)\s*\|\s*(ba|z|k|da)?sh\b")

    add(
        "RCE",
        "rce_backtick_path_cmd",
        r"`\s*(cat|wget|bash|curl)\s+(-[a-zA-Z]+\s+)?[/a-zA-Z0-9_.]+`",
    )

    add("RCE", "rce_backtick_info_cmd", r"`\s*(uname|hostname|pwd)\s*(-[a-zA-Z]+)?`")

    add("RCE", "rce_backtick_echo", r"`\s*echo\s+['\"]?[a-zA-Z0-9_\-\s]+['\"]?`")

    add(
        "RCE",
        "rce_dollar_paren",
        r"\$\(\s*(cat|ls|id|whoami|curl|wget|bash|sh|python|perl|"
        r"ruby|php|nc|ncat|ping|nslookup|dig|echo|printf|awk|sed|head|tail|grep)\s",
    )

    add("RCE", "rce_bash_redirect", r"(bash|sh|zsh)\s+-[icx]\s+['\"]")

    add("RCE", "rce_bash_c_option", r"\b(bash|sh)\s+-c\s+['\"]")

    add("RCE", "rce_reverse_shell_bash", r"bash\s+-i\s+>&?\s*/dev/tcp/")

    add("RCE", "rce_reverse_shell_mkfifo", r"mkfifo\s+/tmp/\w+\s*;\s*(cat|nc)")

    add("RCE", "rce_reverse_shell_nc", r"nc\s+-[enlvp]+\s+[\d.]+\s+\d+\s+-e\s+/(bin|usr)")

    add(
        "RCE",
        "rce_reverse_shell_python",
        r"python[23]?\s+-c\s+['\"]import\s+(socket|subprocess|os)",
    )

    add("RCE", "rce_reverse_shell_perl", r"perl\s+-e\s+['\"].*socket.*exec")

    add("RCE", "rce_reverse_shell_ruby", r"ruby\s+-rsocket\s+-e")

    add("RCE", "rce_reverse_shell_socat", r"socat\s+\S*exec:")

    add("RCE", "rce_dev_tcp", r"/dev/(tcp|udp)/[\d.]+/\d+")

    add(
        "RCE",
        "rce_eval_exec",
        r"\b(eval|exec|system|passthru|popen|proc_open|shell_exec|"
        r"assert|preg_replace\s*/e)\s*\(['\"]",
    )

    add("RCE", "rce_cgi_bin", r"/cgi-bin/[\w\-]+\.(cgi|sh|pl|py)\?")

    add(
        "RCE",
        "rce_etc_passwd",
        r"(cat|head|tail|less|more|grep|awk|sed)\s+/etc/(passwd|shadow|group)",
    )

    add("RCE", "rce_etc_init", r"/etc/(init\.d|rc\.d|cron\.d)/\w+")

    add(
        "RCE",
        "rce_powershell",
        r"(powershell|pwsh)\s+(-enc|-encodedcommand|-command|-exec\s+bypass|" r"-nop|-w\s+hidden)",
        re.IGNORECASE,
    )

    add("RCE", "rce_windows_cmd", r"cmd\s*/c\s+[\w\"']", re.IGNORECASE)

    add(
        "RCE",
        "rce_windows_exec",
        r"(wscript|cscript|rundll32|regsvr32|mshta|certutil)\s+[\w/\\]",
        re.IGNORECASE,
    )

    # Download piped into an interpreter. Three rules, because until 2026-11-27 whether such
    # a line was `RCE` depended on the tool it named: `curl\s+\S+\s*\|` allowed one token
    # between `curl` and the pipe, so `curl -fsSL <url> | sh` — the commonest spelling there
    # is — did not match, and the wget rule wanted `-O -` in exactly that form. Measured on the
    # Redis decoy's cron lines: `wget -q -O- <url> | sh` 12 of 12 labelled (by an SMB rule that
    # matched the bare word `wget`), `curl -fsSL <url> | sh` 0 of 12, and 0 of 24 for the two
    # lines that call the kit's renamed copies of the tools. Over 30 days 411 of 900
    # download-carrying `SET` rows had no `RCE`.
    #
    # `(?:\w+=\S+\s+)*` lets an environment assignment stand before the interpreter
    # (`| TM_NAME=x sh`), `(?:/\S*/)?` a path (`| /bin/sh`). The stretch before the pipe is
    # bounded and cannot cross a second pipe or a newline, so the scan stays linear.
    add(
        "RCE",
        "rce_curl_pipe",
        r"\bcurl\b[^|\n]{1,300}\|\s*(?:\w+=\S+\s+)*(?:/\S*/)?(?:bash|sh|python[23]?|perl)\b",
    )

    add(
        "RCE",
        "rce_wget_pipe",
        r"\bwget\b[^|\n]{1,300}\|\s*(?:\w+=\S+\s+)*(?:/\S*/)?(?:bash|sh)\b",
    )

    # The same line whatever the fetch tool is called: a URL, then a pipe into a shell. This
    # is the one that survives a kit renaming `curl` to `cd1`.
    add(
        "RCE",
        "rce_url_pipe_shell",
        r"https?://[^\s|'\"<>]{4,300}[^|\n]{0,80}\|\s*(?:\w+=\S+\s+)*(?:/\S*/)?(?:ba|da|z|k)?sh\b",
    )

    # A crontab entry that names a URL. No pipe is needed for this to be code execution: the
    # 489-character installer of 2026-11-26 downloads to a dot-file and runs it in a second
    # command. The five-field schedule is the anchor, so this cannot fire on prose.
    #
    # The schedule may also be one of cron's nicknames. Measured 2026-12-03 on the Redis decoy:
    # two kit variants write `@hourly python -c "import urllib2; print urllib2.urlopen(...)"`,
    # twelve values in 70 hours, and none was `RCE` -- no five fields, no pipe, and the
    # `python -c` rule below wanted the quote where the stored JSON has a backslash first.
    add(
        "RCE",
        "cron_line_fetches_url",
        r"(?:(?:\*/\d+|\*)(?:\s+\*){4}\s|"
        # A nickname is one word, and `@daily` is also a way to address somebody, so this
        # branch wants a fetching tool named between the schedule and the URL.
        r"@(?:reboot|hourly|daily|midnight|weekly|monthly|yearly|annually)\s[^\n]{0,200}?"
        r"\b(?:curl|wget|urlopen|python[23]?|perl|php|tftp|ftpget|lwp-download)\b)"
        r"[^\n]{0,600}?https?://",
    )

    # A command separator, then a fetch tool, then a URL -- in whatever encoding a query string
    # gave it. This is the router and DVR injection of the Mirai and Mozi families
    # (`setup.cgi?...&cmd=rm+-rf+/tmp/*;wget+http://...`, `/shell?cd+/tmp+||+...;+wget+http://`),
    # which downloads to a file and runs it in a later command, so no pipe rule sees it.
    # Measured 2026-12-03: after the narrowing of 11-27 these rows matched nothing at all --
    # 71 of them on three sensors kept an `RCE` label with no pattern row behind it, and every
    # one that arrived since has been unlabelled. The separator is the anchor: a search for
    # the words "wget http" has none.
    #
    # Two more spellings, found by the dry run of the first version on one sensor, where it
    # would have left them with no label at all: the fetch as the whole value of a command
    # parameter (`/device.rsp?...&mdc=wget+http://...`, no separator because the parameter IS
    # the command), and `${IFS}` standing for the space (`;(/bin/busybox${IFS}wget${IFS}...`).
    _ws = r"(?:\+|%20|\s|\$\{IFS\}|\$%7BIFS%7D|\$IFS)"
    add(
        "RCE",
        "rce_separator_fetch_url",
        r"(?:(?:;|%3B|\|\||%7C%7C|&&|%26%26|`|%60|\$\(|%24%28)(?:" + _ws + r"|\(|%28)*"
        r"|[?&](?:cmd|command|mdc|exec|syscmd|shell|run)=)"
        r"(?:(?:/bin/)?busybox" + _ws + r"+)?(?:wget|curl|tftp|ftpget)" + _ws + r"+"
        r"[^\s&]{0,80}?https?(?::|%3A)(?:/|%2F){2}",
        re.IGNORECASE,
    )

    # An OGNL expression that reaches for the member-access switch or the action context: the
    # Struts 2 injection (S2-045 puts it in `Content-Type`, others in a parameter). Found
    # 2026-12-03 by the same dry run: 19 such requests on one sensor had kept an `RCE` label
    # from a rule that no longer exists, and no current rule knew the expression at all.
    add(
        "RCE",
        "struts_ognl_injection",
        r"@ognl\.OgnlContext@|#_memberAccess\b|#context\[['\"]com\.opensymphony",
    )

    add("RCE", "rce_curl_output", r"curl\s+.*-o\s+/tmp/\w+")

    add("RCE", "rce_python_import", r"python[23]?\s+-c\s+\\?['\"]?\s*(import|__import__|exec|eval)")

    add("SHELLSHOCK", "rce_env_injection", r"\(\)\s*\{\s*:\s*;\s*\}\s*;")

    add(
        "RCE",
        "rce_param_injection",
        r"[?&](cmd|command|exec|run|system|shell|ping|query|execute|"
        r"func|function|option|load|read|write|process|action)=\s*[|;&`$]",
    )

    add("RCE", "rce_sleep_test", r"[;|&]\s*sleep\s+\d+\s*[;|&]")

    add("RCE", "rce_ping_test", r"[;|&]\s*ping\s+-[cn]\s+\d+\s+")

    add("RCE", "rce_hex_encoded", r"\\x(2f|62|69|6e|73|68)", re.IGNORECASE)  # /bin/sh in hex

    add("PHP", "php_opening_tag", r"<\?php\s")

    add(
        "PHP",
        "php_dangerous_funcs",
        r"\b(system|exec|passthru|shell_exec|popen|proc_open|"
        r"pcntl_exec|eval|assert|preg_replace\s*/e|"
        r"base64_decode|gzinflate|gzuncompress|str_rot13|"
        r"create_function|unserialize)\s*\(",
    )

    add("PHP", "php_wrapper_streams", r"(php://input|php://filter|expect://|data://text)")

    add("DESERIALIZE", "php_serialize_exploit", r"O:\d+:\"[A-Za-z_]+\":\d+:{")

    add(
        "SSTI",
        "ssti_jinja2",
        r"\{\{.*?(__class__|__mro__|__subclasses__|__import__|"
        r"__builtins__|__globals__|config\[)",
    )

    add("SSTI", "ssti_twig", r"\{\{.*?(_self\.env|registerUndefinedFilterCallback)")

    add("SSTI", "ssti_generic_expr", r"\$\{[^}]*(Runtime|getClass|forName|getMethod|invoke)\}")

    add("SSTI", "ssti_freemarker", r"<#assign\s.*?exec|new\s+freemarker")

    add("LOG4SHELL", "log4j_jndi_lookup", r"\$\{jndi:(ldap|rmi|dns|iiop|corba|nds|http)s?://")

    add(
        "LOG4SHELL",
        "log4j_jndi_obfuscated",
        r"\$\{(j|J)\s*\$?\{?.*?(n|N)\s*\$?\{?.*?(d|D)\s*\$?\{?.*?(i|I)\s*:",
    )

    add("LOG4SHELL", "log4j_nested_lookup_bypass", r"\$\{(?:\$\{[^}]{1,8}\}){2,}\s*:")

    add("LOG4SHELL", "log4j_env_lookup", r"\$\{(env|sys|main|ctx|lower|upper):[^}]+\}")

    # A URL pointing at an internal address is a classic SSRF probe — in a request
    # parameter. In a device-discovery announcement it is the device stating where it
    # lives, which is the opposite of an attack. WS-Discovery `Hello` carries
    # `<wsd:XAddrs>http://192.168.x.y:5357/...`, and on PROD that produced 227 SSRF
    # labels in 30 days — every single hit this rule scored, all of them wrong, while the
    # genuine SSRF traffic was caught by ssrf_cloud_metadata and ssrf_gopher_dict.
    #
    # The guard is a whole-payload negative lookahead anchored with \A, because the
    # discovery marker can sit either side of the URL. SSDP is included for the same
    # reason: its NOTIFY carries `LOCATION: http://192.168.x.y` and 2,959 such payloads
    # were already on PROD, kept out of this rule so far only by protocol gating.
    add(
        "SSRF",
        "ssrf_internal_ip",
        r"(?s)\A(?!.*(?:schemas\.xmlsoap\.org/ws/\d{4}/\d{2}/discovery|"
        r"<wsd:XAddrs|XAddrs>|urn:schemas-upnp-org|NOTIFY\s+\*\s+HTTP/1\.1))"
        r".*?(https?|gopher|dict|file)://(127\.\d+\.\d+\.\d+|"
        r"0\.0\.0\.0|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|"
        r"172\.(1[6-9]|2\d|3[01])\.\d+\.\d+|localhost|"
        r"\[::1?\]|0x7f|2130706433)",
    )

    add(
        "SSRF",
        "ssrf_cloud_metadata",
        r"(169\.254\.169\.254|metadata\.google\.internal|" r"100\.100\.100\.200|fd00:ec2::254)",
    )

    add("SSRF", "ssrf_gopher_dict", r"(gopher|dict|file)://")

    add(
        "SSRF",
        "ssrf_dns_rebind_domain",
        r"(https?|gopher|dict|ftp)://(?:[a-z0-9._-]+\.)?"
        r"(localtest\.me|nip\.io|sslip\.io|xip\.io|"
        r"lvh\.me|vcap\.me|fbi\.com|burpcollaborator\.net|oast\.(me|pro|live|site|online|fun))\b",
    )

    add("XXE", "xxe_entity_declaration", r"<!ENTITY\s+\w+\s+(SYSTEM|PUBLIC)\s+['\"]")

    add("XXE", "xxe_parameter_entity", r"<!ENTITY\s+%\s+\w+")

    add("XXE", "xxe_dtd_include", r"<!DOCTYPE\s+\w+\s+\[.*?<!ENTITY", re.DOTALL | re.IGNORECASE)

    add(
        "CRLF",
        "crlf_injection_encoded",
        r"%0[dD]%0[aA]\s*(Set-Cookie|Location|Content-Type|HTTP/\d|X-Forwarded|"
        r"X-XSS|Access-Control|Cache-Control|Pragma|Expires|Host|Transfer-Encoding)",
    )

    add("CRLF", "crlf_header_inject", r"%0[dD]%0[aA]\s*[\w\-]+\s*:")

    add("LDAPI", "ldap_injection_wildcard", r"[(&|][\w=]*\*\)")

    add("LDAPI", "ldap_injection_filter", r"\([\w]+=\*\)\s*\(\|")

    add("SHELLSHOCK", "shellshock_func_def", r"\(\)\s*\{\s*:;\s*\}")

    add("SHELLSHOCK", "shellshock_env_inject", r"\(\)\s*\{[^}]*\}\s*;")

    add(
        "SQLI",
        "nosql_mongo_operator",
        r"\{\s*['\"]?\$?(where|gt|gte|lt|lte|ne|in|nin|regex|exists)['\"]?\s*:",
        re.IGNORECASE,
    )

    add("SQLI", "nosql_mongo_js", r"\$where\s*:\s*['\"]?function\s*\(", re.IGNORECASE)

    add(
        "SQLI",
        "nosql_mongo_injection",
        r"(\{|\[)\s*['\"]?\$[a-zA-Z][a-zA-Z0-9_]*['\"]?\s*:",
        re.IGNORECASE,
    )

    add(
        "SQLI",
        "sqli_time_based_mysql",
        r"(sleep|benchmark|pg_sleep|waitfor\s+delay|dbms_lock\.sleep)\s*\(",
        re.IGNORECASE,
    )

    add(
        "SQLI",
        "sqli_error_based",
        r"(extractvalue|updatexml|exp\(~|geometrycollection)\s*\(",
        re.IGNORECASE,
    )

    add(
        "SQLI",
        "sqli_boolean_based",
        r"(and|or)\s+\d+\s*=\s*\d+|(['\"]\s*(and|or)\s*['\"]?\d)",
        re.IGNORECASE,
    )

    add(
        "SQLI",
        "sqli_json_value",
        r"['\"]value['\"]\s*:\s*['\"].*?(union|select|insert|delete|drop)\b",
        re.IGNORECASE,
    )

    add("SQLI", "sqli_orm_bypass", r"(\.where\(|\.filter\().*?['\"].*?(--|;|union)", re.IGNORECASE)

    add("XSS", "xss_dom_sink_inner", r"(innerHTML|outerHTML)\s*[+]?=", re.IGNORECASE)

    add("XSS", "xss_dom_sink_write", r"document\.(write|writeln)\s*\(", re.IGNORECASE)

    add("XSS", "xss_dom_eval", r"(eval|setTimeout|setInterval|Function)\s*\([^)]*\+", re.IGNORECASE)

    add(
        "XSS",
        "xss_angular_expression",
        r"\{\{.*?(constructor|__proto__|prototype)\s*[\[\(]",
        re.IGNORECASE,
    )

    add(
        "XSS",
        "xss_vue_template",
        r"v-(html|on:[a-z]+)\s*=\s*['\"].*?(constructor|__proto__)",
        re.IGNORECASE,
    )

    add("XSS", "xss_react_dangerously", r"dangerouslySetInnerHTML\s*=\s*\{\{", re.IGNORECASE)

    add(
        "XSS",
        "xss_polyglot_js_html",
        r"jaVasCript:\s*/\*|<svg/onload=|<img/src/onerror=",
        re.IGNORECASE,
    )

    add("XSS", "xss_svg_use", r"<svg[^>]*>.*?<use\s+href=", re.IGNORECASE | re.DOTALL)

    add("XSS", "xss_math_xlink", r"<math>.*?xlink:href=", re.IGNORECASE | re.DOTALL)

    add(
        "XSS", "xss_mutation_noscript", r"<noscript>.*?<(img|svg|iframe)", re.IGNORECASE | re.DOTALL
    )

    add("XSS", "xss_mutation_table", r"<table.*?background\s*=", re.IGNORECASE)

    add("XSS", "xss_csp_bypass_base", r"<base\s+href=", re.IGNORECASE)

    add("XSS", "xss_csp_bypass_meta", r"<meta\s+http-equiv=['\"]?refresh", re.IGNORECASE)

    add("LFI", "LFI_HTTP", r"""GET /..%2F..%2F..%2Fetc%2Fpasswd HTTP/1.1""")

    add("SENSITIVE_FILE", "LFI_HTTP_GET", r"""GET /.env HTTP/1.1""")

    add("LFI", "LFI_etc_passwd_access", r"""\/\.\.\/\.\.\/\.\.\/\.\.\/\.\.\/\.\.\/etc\/passwd""")

    add("SENSITIVE_FILE", "Suspicious_LFI_.env_File_Access", r"""\bGET \/www\/.env\.swp\b""")

    add(
        "LFI",
        "claude_lfi_bash_history_traversal",
        # Was `(\.\./){3,}.*?(…)`: a repeat, then an unbounded gap, tried from every `../` in
        # the text. Cubic -- 2 kB of `../` with no file name after it took 11 s, 4 kB more than
        # 40 s, and the classifier accepts 8 kB (measured 2026-12-05). One request could hold
        # the ingest for minutes. Three traversals and the name within 512 characters is the
        # same statement with a bound; in a longer run the last three are still within reach.
        r"""(?:\.\./){3}.{0,512}?\.bash_history""",
    )

    add(
        "LFI",
        "claude_lfi_directory_traversal_tmp_access",
        r"""\?[^=]*=(\.\./){4,}(tmp|etc|var|usr|home|proc)/[^\s&]*""",
    )

    add(
        "LFI",
        "claude_lfi_encoded_passwd_traversal",
        # Same defect and same repair as `claude_lfi_bash_history_traversal` (13 s on 2 kB).
        r"""(?i)(?:%2e%2e|\.\.)[/\\].{0,512}?(?:etc[/\\]passwd|windows[/\\]system32|boot\.ini)""",
    )

    add("SENSITIVE_FILE", "claude_lfi_env_file_access", r"""GET\s+/?\.env(?:\?.*)?\s+HTTP""")

    add("SENSITIVE_FILE", "claude_lfi_git_config_access", r"""GET\s+/?\.git/config\s+HTTP/""")

    add(
        "RCE",
        "Custom_Exploit",
        # The pipe is a literal. Unescaped (until 2026-11-25) it split the rule in two, and
        # the second half was the three characters space-s-h.
        r"""wget --no-check-certificate -qO- https://\d+\.57\.216\.121/sh \| sh""",
    )

    add(
        "RCE",
        "Suspicious_HTTP_POST_request",
        r"""POST /cgi-bin/.%2e/.%2e/.%2e/.%2e/.%2e/.%2e/.%2e/.%2e/.%2e/.%2e/.%2e/bin/sh HTTP/1.1""",
    )

    add("RCE", "Trojan_Download", r"""rm -rf /tmp/.*\.m""")

    add(
        "RCE",
        "claude_php_rce_shell_exec_injection",
        r"""(<\?php.*?shell_exec\s*\(|shell_exec\s*\(.*?echo.*?\|.*?md5sum)""",
    )

    add(
        "RCE",
        "claude_rce_php_fpm_fastcgi_cve_2019_11043",
        r"""PHP_ADMIN_VALUE.*allow_url_include\s*=\s*On.*auto_prepend_file\s*=\s*php://input|auto_prepend_file\s*=\s*php://input.*PHP_ADMIN_VALUE.*allow_url_include\s*=\s*On""",
    )

    add("RCE", "claude_rce_php_shell_exec_injection", r"""<?php.*shell_exec\(['"].*['"]\)""")

    # ---- CVE-2024-4577 — PHP-CGI argument injection ---------------------------
    # PHP 8.1.<29 / 8.2.<20 / 8.3.<8 on Windows with Apache + PHP-CGI. Windows
    # code-page conversion folds a soft hyphen (%AD / raw 0xAD) into "-", so the
    # query string smuggles CGI switches: `%ADd allow_url_include=1 %ADd
    # auto_prepend_file=php://input` makes PHP execute the request body.
    # Published 2024-06-09 (NVD, status Analyzed).
    #
    # Added 2026-08-27 after a real capture on a sensor was labelled with an
    # unrelated, PoC-less CVE purely because its base64 body was long. The
    # distinguishing mark is the soft hyphen next to a CGI switch — not the size.
    add(
        "RCE",
        "php_cgi_argument_injection_cve_2024_4577",
        r"(?:%ad|\xad)\s*d[+ %]{1,3}(?:allow_url_include|auto_prepend_file|cgi\.force_redirect)",
        re.IGNORECASE,
    )

    # PHPUnit's `eval-stdin.php`, CVE-2017-9841: a development file left inside `vendor/` that
    # executes a POSTed body as PHP. The path was the ONLY thing naming these requests, and it
    # was naming them wrongly -- `redis_dangerous_cmd`'s case-insensitive `EVAL` matched the
    # word in `eval-stdin`, so 57 of 4,000 sampled rows on sensor-b were filed as a Redis attack
    # for asking after a PHP file (measured 2026-11-05). Fixing that rule left the probe with
    # no verdict at all, which is this rule.
    #
    # RECON, not the CVE and not RCE: asking for the path achieves nothing, and the same
    # reasoning that made `sp-webshell-aspx` a RECON verdict applies here. When a body IS
    # posted, `rce_eval_exec` and `php_opening_tag` already name it, so the exploited case is
    # covered without this rule claiming it.
    add(
        "RECON",
        "phpunit_eval_stdin_probe",
        r"/Util/PHP/eval-stdin\.php",
        re.IGNORECASE,
    )

    # ThinkPHP's `invokefunction` RCE (CVE-2018-20062 and the 5.x variants): the framework
    # routes `?s=/index/\think\app/invokefunction` to a call of an arbitrary PHP function with
    # attacker-supplied arguments. Measured 2026-11-08: ~310 rows over 30 days on four sensors,
    # **every one with no verdict**, arriving both as a query string on `/index.php` and
    # `/public/index.php` and inside the `libredtail-http` loader's 46-request door sweep.
    #
    # Two rungs, the same shape the PHP2Shell ladder uses and for the same reason: unlike
    # `phpunit_eval_stdin_probe` above, the request IS the exploit -- the function to invoke is
    # in the URI, so there is nothing left to post. But the overwhelming majority name `md5`,
    # which is the published capability check, and labelling 300 capability checks RCE would
    # claim exactly what `sp-webshell-aspx` was corrected for claiming. So the shape gets PHP,
    # and naming a function that runs a command gets RCE. Measured split: 56 of 57 captured
    # query strings invoke `md5`, one invokes `system` with `printenv`.
    #
    # Not anchored on the backslash: senders send it raw and percent-encoded, the classifier
    # scans both the decoded and the undecoded target, and `app/invokefunction` is the part
    # that does not vary.
    add(
        "PHP",
        "thinkphp_invokefunction",
        r"(?:app|container)/invokefunction",
        re.IGNORECASE,
    )

    # The escalation anchors on the PARAMETER KEY, not on proximity to `invokefunction`. The
    # first version of this rule used a bounded gap -- `invokefunction.{0,120}?(?:system|...)` --
    # and an independent review broke it two ways, both reproduced before this rewrite:
    #
    #   * FALSE NEGATIVE, and on the shape that matters most. PHP ignores parameter order, and
    #     loaders put the long command first: `...invokefunction&function=call_user_func_array
    #     &vars[1][]=cd /tmp; wget http://.../think.x86; chmod +x...&vars[0]=system` exhausts
    #     120 characters long before `vars[0]=system`, so the dropper scored PHP and not RCE.
    #     Widening the gap trades a miss for cost; moving the anchor removes both.
    #   * FALSE POSITIVE, straight to critical. `vars[0]=md5&vars[1][]=exec` -- an md5 of the
    #     string "exec", a capability check -- escalated, as would any argument that happens to
    #     spell a function name.
    #
    # The key is specific enough on its own: `vars[0]=` is ThinkPHP's `call_user_func_array`
    # argument vocabulary. Measured 2026-11-08 across four sensors and 30 days, every row in the
    # store matching `(function|vars[0])=<shell function>` is this exploit -- two rows, two
    # ThinkPHP. Requiring the `invokefunction` token as well needs a bounded gap that costs
    # ~30x more per target (9.9 ms against 0.33 ms on an adversarial 8 KB body, and the
    # classifier scans 10-15 targets per event) to exclude nothing we have ever seen.
    #
    # Severity is RCE's default, critical, and that is deliberate: the review argued for high by
    # analogy with `k8s_etcd_kv_read`, but that rule describes a data read. The neighbours that
    # describe code execution are `rce_eval_exec` (critical) and the PHP2Shell ladder's own
    # escalated rung `php2shell_tag_after_field` -> `CVE_2026_109619` (critical, measured). A GET
    # that names `system` with an argument is the same act as a POST that does, so it takes the
    # same grade.
    add(
        "RCE",
        "thinkphp_invokefunction_exec",
        r"(?:function|vars\[0\])=(?:system|passthru|shell_exec|proc_open|popen|exec|pcntl_exec)\b",
        re.IGNORECASE,
    )

    # The switch pair on its own, however it was smuggled. Both directives are
    # required: `auto_prepend_file` alone appears in legitimate php.ini dumps.
    add(
        "RCE",
        "php_cgi_include_prepend_pair",
        r"allow_url_include\s*(?:=|%3d)\s*1[^\n]{0,120}?auto_prepend_file\s*(?:=|%3d)\s*php://input",
        re.IGNORECASE,
    )

    # --- PHP2Shell: session.upload_progress abuse, CVE-2026-109618 / CVE-2026-109619 -------
    #
    # Measured 2026-10-26 (the PHP2Shell review of 26 October §4): 94 rows on the fleet carried
    # this vector and only 14 were named for it, all of them from Suricata on one sensor.
    # Detection existed in two per-host places — one Suricata rule, and the nginx decoy's own
    # >16 KB overflow indicator — and in no shared place, so each decoy that caught the vector
    # reported something different about it. These rules are that shared place.
    #
    # The discriminator is the FORM FIELD NAME, not the multipart boundary and not the
    # user-agent. The internal IOC sheet for PHP2Shell §3 derives why from every capture on the fleet: the two
    # highest-volume actors generate a fresh random boundary per request (23/23 and 14/14
    # captures), so no boundary constant can ever catch them. The field is the only stable token.
    #
    # The two verdicts are built so that NO attacker-controlled input can talk this down from a
    # dropper to a scan. The first draft of these rules paired a 200-character window for the PHP
    # tag with a negative lookahead for the probe, which meant padding the part headers past 200
    # bytes — or writing `<?=` instead of `<?php` — missed the RCE rule and *satisfied* the probe
    # rule, scoring a working dropper medium instead of critical. So: the vector tag fires on the
    # field alone and always; the CVE is an additive, independent judgement about the presence of
    # a PHP open tag anywhere in the request, in any of its forms, with no length cap. Absence of
    # evidence now yields the weaker tag only, never a positive claim that this was harmless.
    add(
        "PHP2SHELL",
        "php2shell_upload_progress_field",
        r"PHP_SESSION_UPLOAD_PROGRESS",
        re.IGNORECASE,
    )

    # The next stage: the request that names the session file as an include target. The upload
    # only writes the file; this is what would run it. Until 2026-11-27 the family's label
    # stopped at the upload — 43 of 43 uploads labelled, 0 of 120 include requests, so a visit
    # of 38 rows showed as 2. Measured shapes: `?file=/tmp/sess_<id>`,
    # `?page=/tmp/sessions/sess_<id>`, the same behind `php://filter/…/resource=` and behind a
    # traversal, plain and percent-encoded. A parameter value ending in a `sess_` file under a
    # directory is the whole of it, whatever the parameter is called.
    add(
        "PHP2SHELL",
        "php2shell_session_file_include",
        r"[?&][\w\[\].-]{1,40}=[^&\s]{0,200}?(?:/|%2[fF])sess_[A-Za-z0-9,-]{8,}",
    )

    add(
        "CVE_2026_109619",
        "php2shell_upload_progress_rce",
        r"PHP_SESSION_UPLOAD_PROGRESS(?=[\s\S]*<\?(?:php\b|=|\s))",
        re.IGNORECASE,
    )

    # CVE-2026-109618, the parser/resource half of the pair. Same additive shape as the rule
    # above: the vector tag already fired, this is an independent judgement about the nested
    # array form. 94.154.43.7 is the only source on the fleet that uses it (ten bodies,
    # 1,786-422,970 bytes, 240 keys deep), so three groups cost nothing in precision.
    #
    # The OTHER tell for 109618 -- an oversize body on the vector -- is a length, not a token,
    # so it cannot live in a regex at all. It is in `_php2shell_whole_body`, which is also the
    # only path that sees a whole body; this rule and that one are deliberately not equivalent.
    add(
        "CVE_2026_109618",
        "php2shell_upload_progress_exhaustion",
        r"PHP_SESSION_UPLOAD_PROGRESS(?=[\s\S]*(?:\[k\d+\]){3})",
        re.IGNORECASE,
    )

    # The third 109618 tell: a `t[]` repetition spray. `85.11.167.243` sent 10,368 bytes of
    # `A`/`B` grooming and then 149 byte-identical `t[]` parts, each with a command at a fixed
    # offset, in a 62,929-byte body (the internal IOC sheet for PHP2Shell). It carries no `<?php`, no
    # `passthru` and no PHP syntax at all, so the code-injection rule correctly declines it, and
    # the nested-key rule does not match it either: that one is depth, this one is breadth.
    # Until this token existed the shape was caught only by a body length.
    #
    # Three parts is the threshold, and the spans between them are bounded: an unbounded
    # repetition over a 62 KB body is the quadratic shape measured at 11.5 s per event earlier
    # in this phase. The whole body is also counted linearly in `_php2shell_whole_body`, which
    # is the path that sees past the head and tail windows.
    add(
        "CVE_2026_109618",
        "php2shell_t_array_repetition",
        r'name="t\[\]"[\s\S]{0,2048}?name="t\[\]"[\s\S]{0,2048}?name="t\[\]"',
        re.IGNORECASE,
    )

    # Two actors name the campaign in their own user-agent, one of them on a bodyless GET with
    # no vector at all (149.102.240.85, `shellflow-php2shell/1.0`; 85.11.167.243 names the CVE).
    add(
        "PHP2SHELL",
        "php2shell_tool_user_agent",
        r"(?:shellflow-php2shell|php2shell-10961[89])",
        re.IGNORECASE,
    )

    # NODE2SHELL / CVE-2026-111497 -- a Brotli-encoded REQUEST body.
    #
    # The bug is an out-of-bounds write in Node's Brotli decoder, reachable because Express 5
    # with body-parser 2 inflates a `Content-Encoding: br` request body by default. On the
    # server side the only tell before decoding is that header, so this rule is the whole of
    # what detection can honestly claim from headers alone.
    #
    # Measured false-positive rate on the fleet: zero. Over the full retention window to
    # 2026-11-01, counting `metadata->>'headers'` on every non-Suricata row, NOT ONE request
    # carried a Brotli-encoded body -- against 18,300 rows on sensor-a, 15,600 on sensor-b and 2,122
    # on sensor-c that declare `Accept-Encoding: ...br`. Clients offer Brotli constantly; nothing
    # has ever been asked to send it, so anything that does is worth a verdict.
    #
    # The attack_type is deliberately NOT the CVE. A Brotli-encoded body is the precondition and
    # a strong signal, not evidence that the decoder was driven out of bounds -- and a rule that
    # names a CVE it cannot demonstrate is the same mistake as letting an `ET HUNTING` rule's
    # declared CVE become a finding (see ingest/suricata.py). `NODE2SHELL` says the vector is
    # present, which is what we can show, exactly as `PHP2SHELL` does for its own pair.
    #
    # `\bbr\b` so `brotli` does not match: our own ADB decoy's client banner lists `brotli`
    # among its features, and a loose predicate on that string returned 4,275 phantom hits on
    # sensor-c. The header may carry a list (`gzip, br`), hence the surrounding character class.
    # Written in the JSON dialect because that is how a SQL hunt reads it
    # (`metadata->>'headers'`) -- and measured dead in both dialects on 2026-11-05: the
    # classifier skipped a dict-valued metadata field, so it never saw the JSON form, and a
    # capture row carries `Content-Encoding: br` in wire form, which this pattern does not
    # match. Both dialects now reach the rule sweep (`_header_dialects`), so the pattern
    # accepts both. `accept-encoding` cannot match it: that is a different header name.
    add(
        "NODE2SHELL",
        "node2shell_brotli_request_body",
        r'(?:"content-encoding"\s*:\s*"|\bcontent-encoding:[ \t]*)[^"\r\n]*\bbr\b',
        re.IGNORECASE,
    )

    # --- React2Shell / CVE-2025-55182 -------------------------------------------------------
    #
    # A prototype-pollution chain in React Server Components' action handler: a body whose
    # first field poisons `__proto__.then` and sets `status: "resolved_model"` makes the server
    # EVALUATE the attacker's `_response._prefix` string while resolving the action. The output
    # returns inside the `NEXT_REDIRECT` digest, so a successful hit needs no second request.
    #
    # Measured over 14 days (the internal IOC sheet for React2Shell (CVE-2025-55182) §5): the decoys hold 313
    # request bodies carrying the pollution key and NOT ONE is labelled for the CVE. Every such
    # label in the store is Suricata's, so the two sensors without HTTP DPI see the family as
    # nothing at all. On 2026-11-03 one sender delivered a working reverse shell and the row
    # said `(none)`.
    #
    # The header first, and deliberately apart from the exploit. `Next-Action` appears on 2,721
    # decoy rows against 313 that carry the pollution key -- the same tooling sends it across a
    # whole path sweep -- so it is the kit's footprint and the exploit is classified from the
    # BODY. Reading the header as exploitation would make 89% of what we call RCE a path probe.
    # `X-Nextjs-Request-Id` co-occurs and gets no rule: every Next.js build sends it.
    #
    # The verdict is SCANNER, not REACT_SERVER_ACTION -- corrected 2026-11-09 after the operator
    # flagged a row reading `REACT_SERVER_ACTION  GET /SitePages/Home.aspx`. He was right, and
    # the measurement is worse than the single row suggested. Of the 4,766 rows carrying the old
    # token over 30 days on four sensors, every one does hold the header (so the pattern was
    # never the defect) but only 653 carry the exploit and 529 sit on a Next.js surface:
    # **3,584 -- 75% -- are a sweeper spraying the header at `/SitePages/Home.aspx`,
    # `/admin/phpinfo.php` and a pile of `.env` paths.** On sensor-b alone that is 3,167 rows, of
    # which 3,158 are bare GETs.
    #
    # A verdict has to be true of the request it lands on, and `REACT_SERVER_ACTION` names a
    # technology those requests never touch. The discriminator is the PATH, which no single rule
    # can reach: the classifier matches each target separately, so no pattern can require the
    # header AND the path (same constraint recorded for the CONNECT rules). So the honest token
    # is the one this rule was already mapped to -- T1595.002, Active Scanning -- which is
    # SCANNER, at its default `info`: the row is a fact about the client, not a threat to us.
    # The toolchain stays queryable by `rule_name` in `attack_patterns`, which is exactly what
    # migration 0015's `idx_attack_patterns_rule_name` is for.
    #
    # Same class of correction as `sp-webshell-aspx` (a bare GET filed HIGH) and the same lesson:
    # a sender-controlled header is a claim about the client, never evidence about the request.
    # `REACT_SERVER_ACTION` keeps its severity and MITRE entries because ~4,766 stored rows still
    # carry it until a corrective pass runs; nothing emits it any more.
    add(
        "SCANNER",
        "react_server_action_header",
        r'(?:"next-action"\s*:\s*"|\bnext-action:[ \t]*)[^"\r\n]',
        re.IGNORECASE,
    )

    # A conjunction in a regex is a lookahead, and a lookahead restarts a scan at every
    # occurrence of its anchor -- quadratic on a body that repeats the anchor, which is the
    # attacker's choice. Measured 2026-11-05 with an unbounded `[\s\S]*`: 183 ms for one
    # 8 KB target and 11.5 s for one 64 KB body, on a body of nothing but repeated tokens.
    # So the registry patterns anchor on the pollution key, in the order every capture on the
    # fleet actually uses, with the lookahead bounded at 512 bytes -- twenty times the distance
    # measured between the two tokens. The cost per anchor is then a constant. The other order,
    # and any distance, is decided by `_react2shell_whole_body`: two string searches, no
    # backtracking, linear in the body -- the same split `_php2shell_whole_body` uses for the
    # same reason, and a strict superset of what these patterns match.
    # The exploit tell: the poisoning reference AND the state that makes the handler resolve
    # it. Either token alone is not the CVE -- the chain does not fire without `resolved_model`,
    # and claiming a CVE from half its evidence is the defect Phase A was about. Together they
    # have no benign form. Field order belongs to the attacker, so both orders match; the key
    # occurs once per body, so the lookahead costs one forward scan.
    add(
        "CVE_2025_55182",
        "react2shell_proto_pollution",
        r"\$1:__proto__:then(?=[\s\S]{0,512}resolved_model)",
        re.IGNORECASE,
    )

    # The graded-down case. `206104+true+7358727` = 7564832 -- a value only JavaScript coercion
    # produces, so the arithmetic alone confirms the string was evaluated, and it confirms
    # nothing else: no process started, nothing written, nothing read. Gated on the pollution
    # key in both orders, because arithmetic on its own names no CVE.
    #
    # The sheet's item 4 groups `execSync('echo <marker>')` with this at MEDIUM. It is not the
    # same event: that one spawned `/bin/sh` on the host. It keeps the RCE verdict below.
    add(
        "CVE_2025_55182",
        "react2shell_eval_oracle_arith",
        r"\$1:__proto__:then"
        r"(?=[\s\S]{0,512}\b\d{1,12}\s*\+\s*(?:true|false)\s*\+\s*\d{1,12})",
        re.IGNORECASE,
    )

    # What the evaluated string DID, named independently of how it was delivered. The sheet
    # phrases these as "the CVE, AND the prefix contains child_process"; as their own rules the
    # same bytes are still an RCE through any other sink, and nothing in the registry named
    # `child_process` at all before 2026-11-05. The conjunction stays visible: the event carries
    # the CVE row and this row together.
    add(
        "RCE",
        "node_child_process_require",
        r"require\(\s*['\"]child_process['\"]\s*\)",
        re.IGNORECASE,
    )

    add(
        "RCE",
        "node_sync_command_exec",
        r"\b(?:execSync|spawnSync|execFileSync)\s*\(",
        re.IGNORECASE,
    )

    # The reverse shell, with its destination. `cl.connect(12323,'91.92.40.12',...)`: the C2 is
    # the sender itself, and the pair is what an operator needs out of the row -- so it travels
    # as the matched text, which is where `attack_patterns` keeps it. A literal address is
    # required: a hostname is not an extracted pair, and a rule must not record a claim its
    # match does not carry.
    add(
        "C2",
        "node_reverse_shell_connect",
        r"\.connect\(\s*\d{1,5}\s*,\s*['\"](?:\d{1,3}\.){3}\d{1,3}['\"]",
        re.IGNORECASE,
    )

    # --- NemesIIS / CVE-2026-142748 ---------------------------------------------------------
    #
    # A pre-auth ASP.NET-on-.NET-Framework RCE (CWE-94): during dynamic compilation ASP.NET
    # emits a resource's virtual path verbatim into C#/VB line-pragma directives, and a crafted
    # path closes the directive string and lands attacker source as *compiled code*. The
    # universal no-app chain reaches the in-box Web Administration Tool `default.aspx` under
    # WinSxS from `/` via a `/(X(..))/` cookieless-session token plus `...` legacy traversal;
    # the breakout char is a curly quote (U+201C/D) and the line terminator a U+2028. Public PoC
    # (dinosn) + Searchlight/VulnCheck/Nuclei landed 2026-12-09; the fleet took the first hit the
    # same day and 1919/378/219 events on sensor-c/sensor-a/sensor-b inside four days.
    #
    # Unlike NODE2SHELL/PHP2SHELL above -- where the attack_type is deliberately NOT the CVE
    # because the match is only a precondition -- here the match IS the exploit: the injected
    # compiled source (`#If P=0 ... Shared Sub New ...`, a reflection/compile sink, a shell
    # object) is attacker code, not a vector that might be driven. So naming CVE_2026_142748 is
    # honest, and it is spelled exactly as the PatchWatch Suricata rule writes it
    # (`reference:cve,2026-142748`) so the campaign stays ONE hunt: on sensor-c, whose Suricata is
    # capture-only and lacks the rule, every one of those 1919 events otherwise falls to `LFI`
    # (the `/.../` legacy traversal trips the dot-dot rule) or to `(none)` (the C# `/_layouts/15/`
    # variant). It is named with the single Suricata spelling `CVE_2026_142748`: a second
    # registration under a `NEMESIIS` codename was dead weight — the classifier dedups by rule
    # name, so only the first attack type on a rule name ever emits (removed 2026-12-10).
    #
    # FALSE-POSITIVE DISCIPLINE (from the PatchWatch ruleset): the bare `/(X(..))/`
    # cookieless-session token is a LEGITIMATE ASP.NET feature and is never matched on its own --
    # matching it would tag every cookieless session on a real IIS site as a critical RCE. The
    # alternation keys only on the breakout's own near-zero-FP markers: the WinSxS webadmin
    # component string, a U+2028/U+2029 line separator inside a URL (and its `%e2%80%a8/a9`
    # percent form), and injected VB/C# source tokens none of which occur in a benign URL. It is
    # a flat literal alternation -- linear, no nested quantifier, no conjunction/lookahead -- so
    # it carries none of the quadratic-scan risk of an AND-of-anchors rule.
    _nemesiis_breakout = (
        r"aspnet_webadmin_b03f5f7f11d50a3a"
        r"|[\u2028\u2029]|%e2%80%a[89]"
        r"|#(?:If P=0|Const P=1|ExternalSource)"
        r"|Shared Sub New"
        r"|CompileAssemblyFromSource|CSharpCodeProvider"
        r"|Reflection\.Assembly\.Load"
        r"|CreateObject\(\W{0,4}WScript\.Shell"
    )
    add("CVE_2026_142748", "nemesiis_directive_breakout", _nemesiis_breakout, re.IGNORECASE)
