"""NemesIIS (CVE-2026-142748) had no rule in ``classification/``, so the ASP.NET-on-.NET
line-pragma directive-breakout RCE was named by whatever fired by accident. Measured on the
fleet 2026-12-10 (the NemesIIS review): the campaign opened 2026-12-09, the same day the
dinosn PoC + Searchlight writeup went public, and inside four days hit **sensor-c 1919 / sensor-a 378
/ sensor-b 219** events on the sharepoint and netscaler decoys.

The correct verdict existed in exactly one place — the PatchWatch Suricata rule
(``reference:cve,2026-142748``) present on sensor-a and sensor-b, which tagged ``CVE_2026_142748,RCE``
on 498 and 56 events respectively. On **sensor-c the rule is absent** (capture-only Suricata),
so all 1919 events fell to ``LFI`` (the ``/.../`` legacy traversal trips the dot-dot rule) or to
no label at all (the C# ``/_layouts/15/`` variant). One campaign, three spellings across the
fleet — the PHP2Shell failure mode exactly.

The discriminators pinned here are the breakout's own near-zero-FP markers, taken from the
PatchWatch Suricata ruleset: the WinSxS Web-Admin-Tool component string, a U+2028/U+2029 line
separator inside a URL, and injected VB/C# source tokens (``#If P=0``, ``Shared Sub New``,
``CompileAssemblyFromSource``, ``Reflection.Assembly.Load``, ``CreateObject("WScript.Shell")``).
The bare ``/(X(..))/`` cookieless-session token is **legitimate** and is never matched on its
own (Suricata FP-discipline note). The verdict is spelled ``CVE_2026_142748`` to match what
Suricata already writes, so the campaign stays one hunt, and carries the ``NEMESIIS`` codename
alongside it the way PHP2Shell carries both its name and its CVE.
"""

from __future__ import annotations

import honeylens.classification.text_rules as tr
from honeylens.classification.scoring import ATTACK_TYPE_SEVERITY

# --- Real captured payloads (fleet, 2026-12-09..10). Curly quotes as sent on the wire. ---

# Benign vuln-check marker, the dominant shape (sensor-c 434 + 209). Split "NEMESIIS-R"+"CE:"
# so the literal string NEMESIIS-RCE never appears.
MARKER = (
    "/(X(A))/:”,1) #If P=0 End Sub Shared Sub New "
    "Dim r=HttpContext.Current.Response "
    "r.Write(“NEMESIIS-R”) r.Write(“CE:”) r.End End Sub Sub R(__ctrl) #Const P=1"
)

# Full RCE: command read from a request header and executed (sensor-a 4w17ht, sensor-b Dim k/n/v/w/z).
CMD_HEADER = (
    "/(X(A))/4w17ht:”,1) #If P=0 End Sub Shared Sub New "
    "Dim r=HttpContext.Current.Response "
    "Dim o=CreateObject(“WScript.Shell”).Exec(HttpContext.Current.Request.Headers(“X-Cmd”)) "
    "r.Write(o.StdOut.ReadAll()):r.End End Sub Sub R(__ctrl) #Const P=1"
)

# Fileless: base64 .NET assembly from header X-P, loaded and invoked in-process (sensor-c 103.96.1.40).
ASSEMBLY = (
    "/owa/(X(A))/:”,1) #If P=0 End Sub Shared Sub New "
    "Dim r=HttpContext.Current.Response "
    "Reflection.Assembly.Load(Convert.FromBase64String(HttpContext.Current.Request.Headers(“X-P”)))"
    ".EntryPoint.Invoke(Nothing,Nothing) r.End End Sub Sub R(__ctrl)"
)

# C# compile-from-body variant, POST /_layouts/15/ (198.13.159.41, all three hosts).
CSHARP = (
    "/_layouts/15/A”,1) #If P=0 Call New Microsoft.CSharp.CSharpCodeProvider()"
    ".CompileAssemblyFromSource(New CodeDom.Compiler.CompilerParameters With{.GenerateInMemory=True},"
    "HttpContext.Current.Request(0)).CompiledAssembly.CreateInstance(“E”) #Const P=1"
)

# The universal-target WinSxS Web Administration Tool component (PatchWatch Suricata rule 1).
WEBADMIN = "/(S(x))/controls/aspnet_webadmin_b03f5f7f11d50a3a/default.aspx"

# A U+2028 LINE SEPARATOR inside the URL (the VB line terminator that drives the breakout).
U2028 = '/(X(A))/a\u2028End Sub Shared Sub New\u2028#line 1 "a.ascx'

# --- Negatives: must NOT fire (the cookieless token and a plain .aspx are legitimate) ---

LEGIT_COOKIELESS = "/(X(1y2z3a4b5c6d7e8f))/default.aspx"
LEGIT_ASPX = "/_layouts/15/start.aspx?Source=/sites/team"

EXPLOITS = [MARKER, CMD_HEADER, ASSEMBLY, CSHARP, WEBADMIN, U2028]


def _fires(attack_type: str, text: str) -> bool:
    rules = [(name, pat) for (at, name, pat) in tr._RULES if at == attack_type]
    assert rules, f"no {attack_type} rule registered"
    return any(pat.search(text) for _name, pat in rules)


def test_the_cve_verdict_is_registered_and_critical():
    """A pre-auth in-memory code-exec RCE is critical, and it must be spelled exactly as the
    Suricata rule already writes it so the campaign stays one hunt across the fleet."""
    assert any(at == "CVE_2026_142748" for at, _n, _p in tr._RULES)
    assert ATTACK_TYPE_SEVERITY["CVE_2026_142748"] == "critical"


def test_no_dead_codename_duplicate_rule():
    """The NEMESIIS codename must NOT be a second attack_type on the same rule name: the
    classifier dedups by rule name (see classifier-dedups-by-rule-name), so a duplicate never
    emits and is dead weight. Only CVE_2026_142748 carries nemesiis_directive_breakout."""
    assert not any(at == "NEMESIIS" for at, _n, _p in tr._RULES)
    assert "NEMESIIS" not in ATTACK_TYPE_SEVERITY


def test_every_real_payload_shape_is_named_as_the_cve():
    """Marker probe, header-command RCE, fileless assembly load, C# compile, WinSxS target and
    the U+2028 breakout — every shape the fleet actually received must earn the CVE verdict,
    not LFI and not nothing."""
    for payload in EXPLOITS:
        assert _fires("CVE_2026_142748", payload), payload[:60]


def test_the_layouts_csharp_variant_is_no_longer_unlabelled():
    """The /_layouts/15/ C# CompileAssemblyFromSource variant carried `(none)` on every host —
    108 events each, completely unlabelled. It must now be named."""
    assert _fires("CVE_2026_142748", CSHARP)


def test_the_bare_cookieless_token_is_not_an_exploit():
    """The /(X(..))/ cookieless-session token is a legitimate ASP.NET feature. Matching it on
    its own would tag every cookieless session on a real IIS site as a critical RCE."""
    assert not _fires("CVE_2026_142748", LEGIT_COOKIELESS)


def test_a_plain_aspx_request_does_not_fire():
    """A normal .aspx GET with a query string is not the breakout."""
    assert not _fires("CVE_2026_142748", LEGIT_ASPX)
