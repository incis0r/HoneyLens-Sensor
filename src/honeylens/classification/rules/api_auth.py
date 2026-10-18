"""Text attack-detection rules — group: api_auth.

Auto-relocated from classification/text_rules.py (Phase 2 / T8). The rule
literals are verbatim; edit rules here, not in the façade.
"""

import re


def register(add):
    add(
        "CREDENTIAL",
        "cred_default_login",
        r"(admin|root|administrator|test|guest|user|oracle|"
        r"postgres|mysql|sa|ftp|anonymous):(admin|root|password|"
        r"123456|12345678|test|guest|default|pass|toor|changeme|"
        r"letmein|dragon|master|qwerty|abc123|monkey|shadow|"
        r"654321|111111|1234|passwd)",
    )

    add(
        "CREDENTIAL",
        "cred_auth_payload",
        r"(username|login|user|passwd|password|pass|pwd|secret|"
        r"credential|token|api_key|apikey)\s*[=:]\s*\S{3,}",
    )

    add("CREDENTIAL", "cred_basic_auth_header", r"Authorization:\s*Basic\s+[A-Za-z0-9+/=]{10,}")

    # ---------------------------------------------------------------- CVE-2026-114938
    # "Java4Shell": `java.util.Base64.Decoder.decode` on a pre-fix HotSpot JDK running on an
    # AVX-512 VBMI CPU writes 64 bytes past its output buffer while rejecting a malformed
    # Base64 tail, *before* throwing. Tomcat's
    # `BasicAuthenticator$BasicCredentials.parseBase64()` and Jetty 12's `BasicAuthenticator`
    # hand the attacker's blob to that decoder **before authenticating anyone**, so the whole
    # pre-auth trigger fits in one request header.
    #
    # The discriminator is the blob's length modulo 4, and it has to be exactly that:
    #
    #  * `len % 4 == 1` cannot be valid Base64 in any encoding — four characters carry three
    #    bytes and there is no bit pattern that leaves one character over. No client emits it.
    #    The probe ladder measured on the fleet 2026-11-18 (`31.76.87.52`, four sensors) is
    #    `QQ==` (valid control), `AAA==`, `"A"*64 + "="` and `"A"*128 + "="` — 5, 65 and 129
    #    characters, every malformed rung `≡ 1 (mod 4)`.
    #  * `len % 4` of 2 or 3 is **not** usable. The same 30-day window carries a 63-character
    #    unpadded blob from two addresses that decodes to
    #    `caldav_public_user@localhost:caldav_public_user` — a real credential. "Not a multiple
    #    of four" would call that an exploit attempt.
    #
    # Anchored on the literal `Basic` on purpose, with the header name optional. `(?:X{4})*X`
    # left free-floating is a backtracking trap on a 4096-character target
    # (`regex-conjunction-is-quadratic`); after a literal that occurs once or twice per request
    # there is nothing to scan from. Measured worst case with this anchor: 0.19 ms on a
    # 4096-character blob.
    #
    # The header name is optional because the decoys serialise the same header three ways and a
    # rule that demanded the name fired on only two of them: wire form
    # `Authorization: Basic …`, the JSON form `"authorization": "Basic …"` a header dict
    # becomes, and the **bare value** `Basic …` that the Kubernetes decoy writes into a flat
    # `authorization` field. The third was measured failing end to end after the decoy was
    # changed to keep the blob — the rule matched a hand-built string and labelled nothing.
    #
    # `Basic` plus whitespace plus 33+ characters of unbroken Base64 alphabet is not a shape
    # prose produces: the run admits no spaces.
    #
    # Only the Basic scheme: a Bearer/JWT value is dot-separated and decoded elsewhere, so
    # claiming this CVE on one would be the decoy-scope defect in a new place.
    #
    # The quote and the colon are ONE alternation, not `"?\s*:\s*"?\s*`. That first spelling
    # let a whitespace run after the colon be split between two `\s*` in N+1 ways, and the
    # prefix is optional and followed by a mandatory literal, so every split gets retried when
    # `Basic` is absent. Measured on `"Authorization:" + " " * n + "x"`: 0.24 ms at n=200,
    # 5.4 ms at n=1000, **82.6 ms at n=4000** — four times the time for twice the input, with
    # the input being an attacker-controlled header value. The unambiguous form is 0.18 ms at
    # n=4000. Same defect class as `regex-conjunction-is-quadratic`, and the first cost check
    # missed it because it varied the length of the Base64 run and not the whitespace.
    _BASIC_PREFIX = r'(?:(?:Proxy-)?Authorization(?:"\s*:\s*"|\s*:\s*))?Basic\s+'
    _B64 = r"[A-Za-z0-9+/=]"

    # ≥33 characters and `≡ 1 (mod 4)`: long enough to reach the VBMI intrinsic (its gate is 31
    # bytes on the 21 line, 128 on the 17 line) and therefore the shape that can actually write.
    add(
        "CVE_2026_114938",
        "java4shell_basic_auth_overwrite_length",
        _BASIC_PREFIX + r"(?:" + _B64 + r"{4}){8,}" + _B64 + r"(?!" + _B64 + r")",
        re.IGNORECASE,
    )

    # 5 to 29 characters and `≡ 1 (mod 4)`: malformed, too short to reach the intrinsic, and part
    # of the same ladder. Scored down in `RULE_SEVERITY_OVERRIDE`, not dropped — the rung is
    # how the probe decides whether to send the long one.
    add(
        "CVE_2026_114938",
        "java4shell_basic_auth_malformed_short",
        _BASIC_PREFIX + r"(?:" + _B64 + r"{4}){1,7}" + _B64 + r"(?!" + _B64 + r")",
        re.IGNORECASE,
    )

    # ---------------------------------------------- the other carriers, 2026-11-18
    # Everything above keys on `Basic`. Three measured facts moved the rest of the surface:
    #
    #  * **F4** (`AdjProbe16`): `basic sig9a=32`, `url=0`, `mime=0`. Only `Base64.getDecoder()`
    #    takes the vulnerable intrinsic. So a conformant JOSE library — which decodes base64url
    #    — cannot reach it, and JWT is not the vector it looks like.
    #  * **F5** (`AdjProbe8/9`): only the exact 64+1 = 65-character shape fires on that build.
    #    129, 193 and 259 with every malformed tail measured zero. The firing shape therefore
    #    gets its own rule and keeps the critical; every other `mod4 == 1` length is a sweep.
    #  * The fleet's own 30-day census says where the traffic is: **NTLM/Negotiate 168 rows
    #    from 68 sources**, standard padded Base64 straight into `getDecoder()` pre-auth, which
    #    is ten times the Bearer-JWT traffic. SAMLRequest adds 87 rows from ~58 sources.
    #
    # SAML is deliberately NOT here. `SAMLRequest` is percent-encoded on the wire, so `=`
    # arrives as `%3D` and a rule counting characters measures the encoding instead of the
    # token: 52 SAMLRequest rows from 29 fleet sources read `mod4 == 2` for that reason alone,
    # and an attacker who writes padding that way reads back as `mod4 == 0`. Those carriers are
    # graded from the decoded shape (`honeylens.b64_shape.shape_verdict`), where the transport
    # has been undone. A text rule there would be wrong by construction, not merely imprecise.
    _HDR = r'(?:(?:Proxy-)?Authorization(?:"\s*:\s*"|\s*:\s*))?'
    # Base64 characters of either alphabet, padding excluded. Excluding `=` from the run is
    # what makes the padding rule deterministic: the run can only reach the first `=` one way,
    # so there is no split for the engine to retry.
    _NOPAD = r"[A-Za-z0-9+/_-]"

    # Exactly 65 characters: 16 full quads plus the one that cannot exist. The trailing
    # lookahead is what makes it exact — without it this matches the first 65 characters of the
    # 129-character rung and the sweep reads like the shape that writes.
    add(
        "CVE_2026_114938",
        "java4shell_basic_auth_fires_65",
        _HDR + r"Basic\s+(?:" + _B64 + r"{4}){16}" + _B64 + r"(?!" + _B64 + r")",
        re.IGNORECASE,
    )

    add(
        "CVE_2026_114938",
        "java4shell_ntlm_fires_65",
        _HDR + r"(?:NTLM|Negotiate)\s+(?:" + _B64 + r"{4}){16}" + _B64 + r"(?!" + _B64 + r")",
        re.IGNORECASE,
    )

    # Any other `mod4 == 1` NTLM/Negotiate token. No real one exists in the corpus to collide
    # with: all 168 rows are `mod4 == 0` and 44-56 characters long, so this has no measured
    # false positive and is still scored down, because the length that writes is 65.
    add(
        "CVE_2026_114938",
        "java4shell_ntlm_malformed_length",
        _HDR + r"(?:NTLM|Negotiate)\s+(?:" + _B64 + r"{4})+" + _B64 + r"(?!" + _B64 + r")",
        re.IGNORECASE,
    )

    # Padding anywhere in a Bearer value. RFC 7515 section 2 requires it to be omitted, and the
    # fleet agrees: **not one of 282 Bearer tokens from 13 sources carries `=`**, JWT and opaque
    # alike. So `=` here is the tell for the one JWT path F4 leaves reachable — an application
    # that hand-rolls `-_`->`+/` and re-pads into `getDecoder()`. Medium: it says the standard
    # decoder is probably in the path, not that the blob is the shape that writes.
    add(
        "CVE_2026_114938",
        "java4shell_bearer_padded_segment",
        _HDR + r"Bearer\s+[A-Za-z0-9+/_.-]{0,600}=",
        re.IGNORECASE,
    )

    # `=` before a non-`=` character, or more than two pad characters. Illegal in every Base64
    # variant and **invisible to every length rule above**: `AAA=AAAA` is a clean multiple of
    # four, so `mod4` says nothing. This is the `A=` / `AB=` / `===` gap the length rules left
    # open, and it closes without widening `mod4` to 2 or 3 — which the 63-character unpadded
    # credential in the same window proves we cannot do.
    add(
        "CVE_2026_114938",
        "java4shell_illegal_padding_header",
        _HDR
        + r"(?:Basic|NTLM|Negotiate|Bearer)\s+(?:"
        + _NOPAD
        + r"{1,120}=+"
        + _NOPAD
        + r"|"
        + _NOPAD
        + r"{0,120}={3,})",
        re.IGNORECASE,
    )

    add("GRAPHQL", "graphql_introspection_schema", r"__schema\s*\{", re.IGNORECASE)

    add("GRAPHQL", "graphql_introspection_type", r"__type\s*\(\s*name\s*:", re.IGNORECASE)

    add("GRAPHQL", "graphql_introspection_typename", r"__typename\b", re.IGNORECASE)

    add(
        "GRAPHQL",
        "graphql_introspection_full",
        r"query\s+IntrospectionQuery|introspectionQuery",
        re.IGNORECASE,
    )

    add("GRAPHQL", "graphql_batch_query", r"\[\s*\{\s*['\"]query['\"]\s*:", re.IGNORECASE)

    add(
        "GRAPHQL", "graphql_deep_nesting", r"(\{\s*\w+\s*\{){5,}", re.IGNORECASE
    )  # 5+ levels of nesting

    # 10+ aliases — counted, not expressed as a repeated group. The old pattern,
    # `(\w+\s*:\s*\w+\s*\{.*?){10,}`, was quadratic on a near-match (59.6 s for a 3.2 KB
    # payload) because the lazy `.*?` inside `{10,}` can be redistributed across the
    # repetitions. See `_CountingPattern` in text_rules.py.
    # The leading `\b` is not cosmetic. Without it the engine may start a match at every
    # position inside a long run of word characters, scan forward with `\w+`, fail on the
    # missing `:` and backtrack — quadratic again, 491 ms at 8 KB and over 30 s at 64 KB.
    # Anchored to a word boundary it is linear: 1.3 ms at 64 KB, 5.4 ms at 256 KB.
    add(
        "GRAPHQL",
        "graphql_alias_dos",
        r"\b\w+\s*:\s*\w+\s*\{",
        re.IGNORECASE,
        min_count=10,
    )

    add(
        "GRAPHQL",
        "graphql_directive_abuse",
        r"@(skip|include|deprecated)\s*\([^)]*\)\s*@",
        re.IGNORECASE,
    )

    add(
        "GRAPHQL",
        "graphql_sqli",
        r"(mutation|query)\s*\{.*?['\"].*?(union|select|insert|delete)\s",
        re.IGNORECASE,
    )

    add(
        "GRAPHQL",
        "graphql_nosql_injection",
        r"variables.*?\$\w+.*?(\$ne|\$gt|\$regex)",
        re.IGNORECASE,
    )

    add(
        "API_ABUSE", "jwt_none_algorithm", r"eyJ[A-Za-z0-9_-]*\.eyJ[A-Za-z0-9_-]*\.$"
    )  # Empty signature

    add("API_ABUSE", "jwt_alg_none", r"['\"]alg['\"]\s*:\s*['\"]none['\"]", re.IGNORECASE)

    add(
        "API_ABUSE",
        "jwt_alg_confusion",
        r"['\"]alg['\"]\s*:\s*['\"]HS(256|384|512)['\"].*RS",
        re.IGNORECASE,
    )

    add(
        "API_ABUSE",
        "jwt_kid_injection",
        r"['\"]kid['\"]\s*:\s*['\"].*?(\.\.\/|;|\\x00|union|select)",
        re.IGNORECASE,
    )

    add(
        "API_ABUSE",
        "jwt_jku_injection",
        r"['\"]jku['\"]\s*:\s*['\"]https?://(?!.*(?:auth0|okta|cognito))",
        re.IGNORECASE,
    )

    add(
        "API_ABUSE",
        "rate_limit_bypass_xff",
        r"X-Forwarded-For:\s*127\.0\.0\.1|X-Forwarded-For:\s*localhost",
        re.IGNORECASE,
    )

    # These two tested the PRESENCE of a header the fleet's own edge sets on every forwarded
    # request. That cost nothing while header text was invisible to the rule sweep on decoy
    # rows; once it became visible (2026-11-05), 1,133 of 4,000 sampled rows on sensor-b would
    # have been labelled API_ABUSE, against 0 stored, with 399 distinct ordinary public client
    # addresses in those headers -- our own real-IP attribution, which is why
    # the internal IOC sheet for real-IP header spoofing measured `gap=0` on six sensors.
    #
    # The honest predicate is that sheet's item 2: the CLAIMED VALUE is unroutable as a client.
    # Nothing reaches us FROM loopback, from `0.0.0.0` or from private space, so the claim is
    # intent rather than a misconfigured proxy. Measured in the same sample, the real signal
    # survives: `X-Client-IP: 172.16.0.1`, `True-Client-IP: 127.0.0.1` and
    # `X-Originating-IP: 192.168.1.1` all occur.
    #
    # Item 1 of the sheet -- the header arriving from a peer that is NOT the configured proxy --
    # is not implementable here: classification sees the claimed value and never the peer. It
    # belongs where the peer is known, beside B5b's reverse-DNS check.
    #
    # `"?[ \t]*:[ \t]*"?` reads both dialects: `X-Real-IP: 10.0.0.1` from a capture row and
    # `"x-real-ip": "10.0.0.1"` from a decoy's header dict.
    add(
        "API_ABUSE",
        "rate_limit_bypass_headers",
        r"\b(?:x-real-ip|x-originating-ip|x-client-ip|true-client-ip|cf-connecting-ip"
        r"|x-remote-addr)\"?[ \t]*:[ \t]*\"?"
        r"(?:127\.|0\.0\.0\.0|::1|localhost|10\.|192\.168\.|172\.(?:1[6-9]|2[0-9]|3[01])\.)",
        re.IGNORECASE,
    )

    # Same correction for `X-Forwarded-Host`, which the edge also sets: 247 of its 255
    # occurrences on sensor-b carried the bypass value `localhost` and the other 8 were our own
    # front's hostname. `X-Original-URL` keeps the presence test -- it overrides the routed path
    # inside the application, nothing of ours sends it, and all 8 measured occurrences carried
    # attacker paths.
    # The internal IOC sheet for real-IP header spoofing §6.3: `X-Custom-IP-Authorization` as its own token,
    # because the name only appears in bypass recipes. Measured 313 occurrences on sensor-b -- 247
    # of them carrying `127.0.0.1` -- and 7 on sensor-a. Unlike the real-IP headers above, the value
    # does not have to be unroutable: nothing legitimate sends this header at all, and 66
    # distinct values were measured.
    add(
        "API_ABUSE",
        "header_custom_ip_authorization",
        r"\bx-custom-ip-authorization\"?[ \t]*:",
        re.IGNORECASE,
    )

    # §6.4 and §5: `45.61.178.105` wrapped its sweep in `Via: 1.1 442.cloudfront.net (Squid/5.0)`
    # AND a `cf-ray`, both randomised per request, over a hunt for CI secrets. A request does
    # not transit CloudFront and Cloudflare at once, so the pair contradicts itself on its face
    # -- no peer lookup needed, which is what makes this one implementable here while §6.1 is
    # not. 292 `cf-ray` and 249 `Via: *.cloudfront.net` rows on sensor-b; either header alone is
    # ordinary and gets nothing.
    add(
        "FORGED_ORIGIN",
        "forged_cdn_provenance",
        r"cloudfront\.net[\s\S]{0,1024}?\bcf-ray\"?[ \t]*:"
        r"|\bcf-ray\"?[ \t]*:[\s\S]{0,1024}?cloudfront\.net",
        re.IGNORECASE,
    )

    add(
        "API_ABUSE",
        "rate_limit_bypass_origin",
        r"\bx-forwarded-host\"?[ \t]*:[ \t]*\"?"
        r"(?:localhost|127\.|0\.0\.0\.0|::1|10\.|192\.168\.|172\.(?:1[6-9]|2[0-9]|3[01])\.)"
        r"|\bx-original-url\"?[ \t]*:[ \t]*\"?[^\s\"]",
        re.IGNORECASE,
    )

    add(
        "API_ABUSE",
        "idor_sequential_id",
        r"/api/v\d+/(users?|accounts?|orders?|profiles?|documents?)/\d{1,10}\b",
        re.IGNORECASE,
    )

    add(
        "API_ABUSE",
        "idor_uuid_enum",
        r"[?&](id|user_id|account_id|order_id)=[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
        re.IGNORECASE,
    )

    add(
        "API_ABUSE",
        "mass_assignment_admin",
        r"['\"]is_?admin['\"]\s*:\s*(true|1|['\"]true['\"])",
        re.IGNORECASE,
    )

    add(
        "API_ABUSE",
        "mass_assignment_role",
        r"['\"]role['\"]\s*:\s*['\"]?(admin|superuser|root)",
        re.IGNORECASE,
    )

    add(
        "API_ABUSE",
        "mass_assignment_privilege",
        r"['\"]privilege['\"]\s*:\s*['\"]?(elevated|admin|write)",
        re.IGNORECASE,
    )

    add("API_ABUSE", "http_param_pollution", r"[?&](\w+)=[^&]*&\1=", re.IGNORECASE)

    add(
        "API_ABUSE",
        "api_key_param",
        r"[?&](api_?key|access_?token|auth_?token|bearer)=\w{20,}",
        re.IGNORECASE,
    )

    add("AUTH_ATTACK", "credential_bulk_format", r"(user|email|login)\[\d+\]\s*=", re.IGNORECASE)

    # The quantifiers are bounded, and that is the whole point of the change. Unbounded, the
    # leading class consumed a target to its end at EVERY start position before backtracking to
    # look for the `@` -- quadratic in the attacker's own input. Measured 2026-11-05 on one
    # 8 KB target of a single repeated character: 770 ms in this rule alone, and ~3 s for the
    # event once the head, tail and decoded targets are each scanned. An attacker chooses that
    # input. RFC 5321 caps a local part at 64 characters and a domain at 253, so the bounds
    # cost nothing a real combo list would contain.
    add(
        "AUTH_ATTACK",
        "credential_combo_list",
        r"[a-zA-Z0-9._%+-]{3,64}@[a-zA-Z0-9.-]{1,253}\.[a-zA-Z]{2,6}:[a-zA-Z0-9!@#$%^&*()_+=\-]{6,}",
    )

    add(
        "AUTH_ATTACK",
        "password_reset_host_injection",
        r"Host:\s*[^\r\n]+\.(evil|attacker|hacker)\.",
        re.IGNORECASE,
    )

    add(
        "AUTH_ATTACK",
        "password_reset_redirect",
        r"(redirect_uri|return_url|next)=https?://(?!localhost)",
        re.IGNORECASE,
    )

    add(
        "AUTH_ATTACK",
        "session_fixation_url",
        r"[?&;](JSESSIONID|PHPSESSID|ASP\.NET_SessionId|sid)=[a-zA-Z0-9]{16,}",
        re.IGNORECASE,
    )

    add(
        "AUTH_ATTACK",
        "session_cookie_inject",
        r"Set-Cookie:.*?(JSESSIONID|PHPSESSID|session)=[^;]+;.*?Path=/",
        re.IGNORECASE,
    )

    add(
        "AUTH_ATTACK",
        "oauth_redirect_bypass",
        r"redirect_uri=https?://[^/]*(@|%40|\\.|\.evil\.)",
        re.IGNORECASE,
    )

    add(
        "AUTH_ATTACK",
        "oauth_open_redirect",
        r"redirect_uri=https?://[^&]*[^a-zA-Z0-9](https?://|//)",
        re.IGNORECASE,
    )

    add(
        "AUTH_ATTACK",
        "oauth_state_missing",
        r"[?&]code=[a-zA-Z0-9_-]{20,}(?!.*[?&]state=)",
        re.IGNORECASE,
    )

    add(
        "AUTH_ATTACK",
        "2fa_bypass_null",
        r"(otp|code|token|2fa|mfa)\s*[=:]\s*(null|undefined|''|\"\"|\[\])",
        re.IGNORECASE,
    )

    add("AUTH_ATTACK", "2fa_bypass_array", r"(otp|code|token|2fa|mfa)\[\]\s*=", re.IGNORECASE)

    add(
        "AUTH_ATTACK",
        "2fa_bypass_type_juggling",
        r"(otp|code|token)\s*[=:]\s*(true|false|0|1)\b",
        re.IGNORECASE,
    )

    add(
        "AUTH_ATTACK",
        "http_basic_auth_default",
        r"Authorization:\s*Basic\s+(YWRtaW46YWRtaW4|YWRtaW46cGFzc3dvcmQ|YWRtaW46MTIzNDU2|cm9vdDpyb290|cm9vdDp0b29y|YWRtaW46YWRtaW4xMjM)",
        re.IGNORECASE,
    )

    add(
        "AUTH_ATTACK",
        "http_form_default_creds",
        r"(username|user|login|email)=(admin|root|administrator|guest|test|demo)&.*(password|passwd|pass|pwd)=(admin|password|123456|root|toor|default|guest|test|demo|admin123|pass123)",
        re.IGNORECASE,
    )

    add(
        "AUTH_ATTACK",
        "json_login_default_creds",
        r"['\"]?(username|user|login)['\"]?\s*:\s*['\"]?(admin|root|administrator)['\"]?\s*,\s*['\"]?(password|passwd|pass)['\"]?\s*:\s*['\"]?(admin|password|123456|root|default)['\"]?",
        re.IGNORECASE,
    )

    add(
        "AUTH_ATTACK",
        "ssh_default_creds",
        r"(ssh|scp|sftp)\s+.*(admin|root|pi|ubuntu|guest)@.*(:\s*|\s+-p\s*)(22|2222)\b",
        re.IGNORECASE,
    )

    add(
        "AUTH_ATTACK",
        "ftp_default_creds",
        r"(USER|PASS)\s+(admin|root|ftp|anonymous|guest|test)\r?\n",
        re.IGNORECASE,
    )

    add(
        "AUTH_ATTACK",
        "db_conn_default_creds",
        r"(mysql|postgres|mongodb|redis|oracle|mssql)://\s*(root|admin|sa|postgres|mongo):?(root|admin|password|123456|'')?@",
        re.IGNORECASE,
    )

    add(
        "AUTH_ATTACK",
        "router_default_creds",
        # Whole words, close together, and no bare `ap`. The pattern this replaces was three
        # unbounded alternations joined by `.*`, so `ap` matched inside `AppleWebKit`,
        # `application/`, `api`, `CAPTURE` and the field name `elapsed_ms`, and the other two
        # groups matched anywhere after it. Measured over 30 days on five sensors: about
        # 3,000 rows, and every commonest match was one of those — a browser User-Agent, an
        # Accept header, a decoy's own field name. Not one named a router.
        r"\b(router|gateway|modem|switch|firewall|access.?point)\b[^\n]{0,40}?"
        r"\b(admin|root|user)\b[^\n]{0,20}?\b(admin|password|1234|default)\b",
        re.IGNORECASE,
    )

    add(
        "AUTH_ATTACK",
        "vnc_weak_auth",
        r"VNC.*(password|auth)\s*[=:]\s*['\"]?(vnc|password|123456|admin)['\"]?",
        re.IGNORECASE,
    )

    add(
        "AUTH_ATTACK",
        "snmp_default_community",
        r"(community|snmp.?string)\s*[=:]\s*['\"]?(public|private|admin|default|cisco|secret)['\"]?",
        re.IGNORECASE,
    )

    add(
        "CREDENTIAL",
        "WebVPN_Login_Attempt",
        r"""/webvpn\/index\.html\?username=\w+&password=\w+&Login=Login""",
    )

    add(
        "CREDENTIAL",
        "claude_cisco_asa_webvpn_credential_attack",
        r"""POST\s+/\+webvpn\+/index\.html.*Login=Login.*password=.*username=""",
    )

    add(
        "CREDENTIAL",
        "claude_cisco_webvpn_credential_attack",
        r"""POST\s+/\+webvpn\+/index\.html.*username=[^&]+&password=[^&]+""",
    )

    add(
        "CREDENTIAL",
        "claude_credential_basic_auth_weak_patterns",
        r"""(?:Authorization|Proxy-Authorization):\s*Basic\s+([A-Za-z0-9+/=]+)""",
    )
