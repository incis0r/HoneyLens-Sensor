"""Text attack-detection rules — group: agent_tooling.

Informational attribution for an agentic tool that names itself on the wire. The
markers here are the *sender's own strings*, so every rule is typed ARTEX_AGENT
(the ARTEX lineage) or AGENT_TOOLING (the other self-naming frameworks), both of
which `scoring.ATTACK_TYPE_SEVERITY` grades `info`: the tag rides alongside
whatever real verdict the request already earned (the Kubernetes reads keep
K8S_ATTACK, the webshell command keeps WEBSHELL_CHECKIN/RCE, the NetScaler
traversal keeps CITRIX_TRAVERSAL) and is never a verdict on its own. A string an
attacker controls cannot buy a severity; it can only tag who left it.

Enriched from the ARTEX IOC sheet §9 and the agentic-frameworks IOC sheet §3/§11.
Scope here is the set the fleet actually sees (measured 2026-12-07): the ARTEX
self-name and command marker, OpenCode/numasec, and the agents that leak an
operator-imposed constraint in their User-Agent (`recon-read-only`,
`hunt<n>-l7a-readonly`, `kubelet-anon-check/1.0`, `ctlplane-fingerprint/1.0`). The
TI-only frameworks with no fleet traffic (the `norma` SDK UA, the ScopeWeaver/
AntiFox/Pojun forks, HexStrike, the CyberStrike *agent* UAs) are deliberately held
back until a sample lands; the one exception is the CyberStrikeAI *webshell* C2
channel, which is an active implant and lives in `implant.py` as WEBSHELL_CHECKIN.
The behavioural signal (a deliberately-nonexistent object followed by a real one)
and the NetScaler `POST /nitro/v1/config/login` CREDENTIAL verdict stay out of
scope here: the first needs cross-request correlation, the second is a real
verdict for a different owner (the login decoy), not an attribution tag.
"""

import re


def register(add):
    # The self-naming token itself, in a User-Agent, a Kubernetes pod name, an etcd/APISIX
    # object name or any other field: `Mozilla/5.0 artex`, `artex-probe`, `artex-c2-<unixtime>`,
    # `artex-probe-i23418`, `artex-i9426-readonly`, `artx-census`, `artx-nonexistent-<hex>`
    # (artex.md §3.2, §11, §12, §15). The leading `\b` is load-bearing, not tidiness: the bare
    # substring `artex` lives inside `cleartext` (a legitimate word in several shipping
    # files), but there is no word boundary before the
    # `a` in `cleartext`/`startex`/`quartex`, so the anchor refuses every such look-alike while
    # still admitting the actor's hyphenated and whitespace-delimited forms.
    # The CamelCase campaign forms `ArtExVerify`/`ArtexProbe` ([RAPORT: MMD]) are admitted via the
    # `verify\b|probe\b` branch. The `artx` branch is tightened from a bare boundary to
    # `[-_][a-z0-9]{2,}`: a lone `artx` is a four-letter run that collides inside Base64/JWT
    # (`+artx/`), while the real forms are always hyphenated (`artx-census`, `artx-nonexistent-`).
    add(
        "ARTEX_AGENT",
        "artex_self_named_object",
        r"\bartex(?:[-_][a-z0-9]|verify\b|probe\b|\b)|\bartx[-_][a-z0-9]{2,}",
        re.IGNORECASE,
    )

    # The per-target command marker the tool echoes through a webshell path so output arriving
    # later can be matched to the host that produced it: `echo ARTEXV2_<target>;id;hostname`
    # (artex.md §4). Its own rule, so the command-execution marker is counted apart from the
    # self-name in a User-Agent or an object. `artexv\d+` does not match rule one above (after
    # `artex` comes `v`, which is neither a word boundary nor `[-_]`), so the two never
    # double-count the same span.
    add(
        "ARTEX_AGENT",
        "artexv_command_marker",
        r"\bartexv\d+_|\becho\s+probe_i\d{3,6}\s*;",
        re.IGNORECASE,
    )

    # --- The other self-naming frameworks (AGENT_TOOLING) -----------------------------------
    #
    # OpenCode / numasec. Two real wire forms measured on the fleet (§0): the slash-versioned
    # agent UA `opencode/1.17.13` and the object/UA `opencode-deployer` (27x on a web-decoy
    # sensor). `created-by-opencode` and `numasec/<ver>` round out the family from [KOD]. The
    # version arms (`/\d+\.\d+`) keep this off a bare path mention of the word.
    add(
        "AGENT_TOOLING",
        "opencode_numasec_agent",
        r"\bnumasec/\d+\.\d+(?:\.\d+)?\b"
        r"|\bopencode(?:/\d+\.\d+(?:\.\d+)?|-(?:deployer|test|smoke|probe|agent))\b"
        r"|\bcreated-by-opencode\b",
        re.IGNORECASE,
    )

    # Agents that leak the operator's prompt constraint in their own User-Agent (§3.14, §0): seen
    # fleet-wide as `recon-read-only` (the dominant form, 44x on one web-decoy sensor and present
    # on every reachable sensor), `hunt<n>-l7a-readonly`, and as `kubelet-anon-check/1.0 (read-only
    # GET)` and `ctlplane-fingerprint/1.0 (...no auth)`. The honeytell is that the agent announces a
    # self-imposed read-only limit while, in the same sessions, sending FortiGate/NetScaler
    # traversals -- but that contradiction is a profile-level correlation; here the UA string alone
    # earns the `info` attribution.
    add(
        "AGENT_TOOLING",
        "agent_constraint_leak_ua",
        r"\b(?:ctlplane-fingerprint|kubelet-anon-check)/\d+\.\d+\b"
        r"|\b(?:recon-read-only|hunt\d*-l7a-readonly)\b",
        re.IGNORECASE,
    )
