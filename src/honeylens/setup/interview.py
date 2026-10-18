"""The plain-text interview behind ``honeylens-setup``: questions in, a SensorConfig out.

Standard library only, numbered menus and one-line prompts, so it works in any terminal and
over a bad link. Every question shows its default in brackets and Enter keeps it; on a re-run
the defaults are the current answers. Input is checked at the prompt (the question is asked
again with the reason), and EOF or Ctrl-C at any prompt raises :class:`Aborted`.

Steps 1 to 3 of the configurator live here (where the sensor sits, the decoy set, what the
chosen decoys need); step 4, apply and prove, is ``honeylens.setup.cli``. The decoy list and
the profiles come from the manifest, so a release that adds a decoy adds it here.
"""

from __future__ import annotations

import ipaddress
import socket
import textwrap
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Mapping
from dataclasses import replace
from pathlib import Path

from honeylens.honeypots.manifest import BY_NAME, HONEYPOTS, PROFILES, Honeypot
from honeylens.setup import model, render
from honeylens.setup.model import (
    CertChoice,
    Features,
    Hardening,
    LlmChoice,
    SensorConfig,
    WafCanary,
)

Read = Callable[[str], str]
Write = Callable[[str], None]
Listening = Callable[[SensorConfig], frozenset[tuple[int, str]]]
Check = Callable[[str], str | None]
OllamaProbe = Callable[[str], str | None]

WIDTH = 100
NO_DEFAULT = "no default"
GENERATED = "generated"
OLLAMA_TIMEOUT = 3.0

_EXPOSURE_TEXT = {
    "public": "directly on a public address",
    "nat": "behind NAT (a router forwards ports to this host)",
    "proxy": "behind a reverse proxy or load balancer",
}
_BACKEND_TEXT = {
    "canned": "canned answers only (templates; nothing leaves this host)",
    "ollama": "an Ollama endpoint you give (address and model)",
}
# Recorded in sensor.toml for a later version; this one downloads and installs nothing.
_POLICY_TEXT = {
    "automatic": "meant to install signed updates automatically (recorded, not applied)",
    "notify": "meant to download and tell, install on request (recorded, not applied)",
    "manual": "do nothing until asked (recorded, not applied)",
}
_CERT_TEXT = {
    "generate": "generate a self-signed certificate that fits the persona (per installation)",
    "import": "import a certificate and key you already have",
}
_VENDOR_DECOYS = ("fortigate", "paloalto", "paloalto-ssh")
_PANOS_DECOYS = ("paloalto", "paloalto-ssh")
_LLM_DECOYS = ("llm", "llm-tls")
_NAME_WIDTH = max(len(hp.name) for hp in HONEYPOTS) + 1


class Aborted(Exception):
    """The operator pressed Ctrl-C or closed input; nothing was decided."""


class Refused(Exception):
    """The operator would not let unknown names in the current file be dropped."""


# ------------------------------------------------------------------ prompting


class _Prompt:
    def __init__(self, read: Read, write: Write) -> None:
        self._read = read
        self._write = write

    def say(self, text: str = "") -> None:
        self._write(text)

    def para(self, text: str) -> None:
        self._write(textwrap.fill(text, WIDTH, initial_indent="  ", subsequent_indent="  "))

    def ask(self, question: str, default: str, check: Check | None = None) -> str:
        """Ask until ``check`` accepts the answer. ``default`` "" means there is none, and
        Enter asks again."""
        shown = default or NO_DEFAULT
        while True:
            try:
                answer = self._read(f"{question} [{shown}]: ")
            except (EOFError, KeyboardInterrupt):
                raise Aborted from None
            answer = answer.strip() or default
            if not answer:
                self.say("  an answer is required")
                continue
            problem = check(answer) if check else None
            if problem:
                for line in problem.split("\n"):
                    self.para(line)
                continue
            return answer

    def yes_no(self, question: str, default: bool) -> bool:
        def check(text: str) -> str | None:
            return None if text.lower() in ("y", "yes", "n", "no") else "answer yes or no"

        return self.ask(question, "yes" if default else "no", check).lower() in ("y", "yes")

    def choose(self, question: str, options: dict[str, str], default: str) -> str:
        """A numbered menu; the answer may be the number or the key."""
        keys = list(options)
        for i, key in enumerate(keys, start=1):
            self.say(f"  {i}. {key:<10} {options[key]}")

        def resolve(text: str) -> str:
            if text in options:
                return text
            if text.isdigit() and 1 <= int(text) <= len(keys):
                return keys[int(text) - 1]
            return ""

        def check(text: str) -> str | None:
            return None if resolve(text) else f"choose 1-{len(keys)} or one of: {', '.join(keys)}"

        return resolve(self.ask(f"{question}, number or name", default, check))


# ------------------------------------------------------------------ checks


def _ports(hp: Honeypot) -> str:
    return ",".join(str(p) for p in hp.ports) + f"/{hp.transport}"


def _name_check(real_hostname: str) -> Check:
    real = {real_hostname.lower(), real_hostname.split(".", 1)[0].lower()} - {""}

    def check(text: str) -> str | None:
        if not render._SAFE_NAME.fullmatch(text):
            return (
                f"{text!r} is not a plain host name (letters, digits, '.', '_', '-'; "
                "at most 63 characters)"
            )
        if text.lower() in real:
            return f"{text!r} is this host's real name; the decoys must present another one"
        return None

    return check


def _network_check(text: str) -> str | None:
    try:
        ipaddress.ip_network(text, strict=False)
    except ValueError:
        return f"{text!r} is not an address or network"
    return None


def _addresses_check(text: str) -> str | None:
    if text == "all":
        return None
    for item in (p.strip() for p in text.split(",")):
        try:
            ipaddress.ip_address(item)
        except ValueError:
            return f"{item!r} is not an IP address"
    return None


def url_problem(text: str) -> str | None:
    """Why ``text`` cannot be the Ollama endpoint, or None. It is stored in sensor.toml, shown
    in the plan and written into a quadlet, so it must carry no credentials, and a query or a
    fragment has no meaning for the API base."""
    if any(ord(c) < 0x21 or ord(c) >= 0x7F for c in text):
        return "the URL contains a space, a control or a non-ASCII character"
    try:
        parts = urllib.parse.urlsplit(text)
    except ValueError:  # e.g. an unclosed IPv6 bracket; the text is not echoed
        return "this is not a well-formed URL (check any [ ] around an IPv6 address)"
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return "only http:// or https:// URLs with a host are accepted"
    if parts.username is not None or parts.password is not None:
        return (
            "credentials in the URL would be stored in sensor.toml, the plan and a unit "
            "file; give the address only"
        )
    if parts.query or "?" in text:
        return "a query (?...) is not allowed in the endpoint URL"
    if parts.fragment or "#" in text:
        return "a fragment (#...) is not allowed in the endpoint URL"
    try:
        parts.port  # noqa: B018 — raises ValueError for a port out of range
    except ValueError:
        return "the port is not a number from 1 to 65535"
    return None


_url_check = url_problem


def _plain_text(text: str) -> str | None:
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in text):
        return "control characters are not allowed"
    if not text.isascii():
        return "use plain ASCII"
    return None


def _file_check(text: str) -> str | None:
    path = Path(text)
    if not path.is_absolute():
        return f"{text}: give an absolute path"
    if not path.is_file():
        return f"{text}: no such file"
    return None


def _int_check(low: int) -> Check:
    def check(text: str) -> str | None:
        if not text.isdigit() or int(text) < low:
            return f"{text!r}: a whole number of at least {low} is needed"
        return None

    return check


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect is an answer, not an instruction: never followed."""

    def redirect_request(self, *args: object, **kwargs: object) -> None:
        return None


def _opener() -> urllib.request.OpenerDirector:
    # ProxyHandler({}): proxy variables in the operator's environment are ignored.
    return urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())


def _tags_url(url: str) -> str:
    parts = urllib.parse.urlsplit(url)
    path = parts.path.rstrip("/") + "/api/tags"
    return urllib.parse.urlunsplit((parts.scheme, parts.netloc, path, "", ""))


def probe_ollama(url: str, timeout: float = OLLAMA_TIMEOUT) -> str | None:
    """``GET <url>/api/tags``, no proxy, no redirect. None when it answered 200; otherwise
    the reason (a redirect is reported as the status it answered with)."""
    problem = url_problem(url)
    if problem:
        return problem
    target = _tags_url(url)
    request = urllib.request.Request(target, method="GET")  # noqa: S310 — scheme checked above
    try:
        with _opener().open(request, timeout=timeout) as resp:
            status = getattr(resp, "status", 200)
            if status != 200:
                return f"{target} answered HTTP {status}"
    except urllib.error.HTTPError as exc:
        hint = " (redirects are not followed)" if 300 <= exc.code < 400 else ""
        return f"{target} answered HTTP {exc.code}{hint}"
    except urllib.error.URLError as exc:
        return f"{target}: {exc.reason}"
    except (OSError, ValueError) as exc:
        return f"{target}: {exc}"
    return None


def _split(text: str) -> tuple[str, ...]:
    return tuple(part.strip() for part in text.split(","))


Interfaces = Mapping[str, "tuple[str, ...] | str"]  # usable addresses, or why there are none


def _interfaces_check(interfaces: Interfaces) -> Check:
    def check(text: str) -> str | None:
        if text == "all":
            return None
        names = _split(text)
        problems = model.interface_problems(names, frozenset(interfaces))
        if problems:
            return "\n".join(problems)
        refused = [r for n in names if isinstance(r := interfaces[n], str)]
        if refused:
            return "\n".join(refused)
        empty = [n for n in names if not interfaces[n]]
        if empty:
            return (
                f"{', '.join(empty)}: no usable address (IPv4 or global IPv6); the management "
                "services could not listen there"
            )
        return None

    return check


def _management_interfaces(
    p: _Prompt, cur: SensorConfig | None, interfaces: Interfaces
) -> tuple[str, ...]:
    p.para(
        "The management services, the API/WebUI on port 60443 and this host's real sshd, "
        "listen on every interface ('all') or only on the interfaces you name, "
        "comma-separated. Their addresses are taken when applying and must be static (a "
        "leased or auto-configured address is refused): if one later changes, only console "
        "access gets you back in."
    )
    p.say("Interfaces of this host:")
    width = max([len(n) for n in interfaces] + [4])
    for name in sorted(interfaces):
        got = interfaces[name]
        if isinstance(got, str):
            shown = "(refused: leased or auto-configured address)"
            if "leased or auto-configured" not in got:
                shown = "(refused)"
        else:
            shown = ", ".join(got) or "(no usable address)"
        p.say(f"  {name:<{width}}  {shown}")
    current = cur.management_interfaces if cur else ()
    answer = p.ask(
        "Management services (API/WebUI and SSH) listen on",
        ", ".join(current) if current else "all",
        _interfaces_check(interfaces),
    )
    return () if answer == "all" else _split(answer)


# ------------------------------------------------------------------ step 1


def _step1(
    p: _Prompt,
    cur: SensorConfig | None,
    hostname: str,
    interfaces: Interfaces,
) -> SensorConfig:
    p.say("Step 1 of 4 - where the sensor sits")
    p.para(
        "The decoys present a host name of their own, separate from this host's real name, "
        "so that nothing an attacker sees names the real machine."
    )
    name = p.ask(
        "Name the decoys present to attackers (not this host's real name)",
        cur.presented_name if cur else "",
        _name_check(hostname),
    )
    p.say("How attackers reach this host:")
    exposure = p.choose("Exposure", _EXPOSURE_TEXT, cur.exposure if cur else "public")
    proxy = ""
    if exposure == "proxy":
        p.para(
            "Behind a proxy every connection comes from the proxy. Decoys that read PROXY "
            "protocol or X-Real-IP are told to trust exactly this address; the plan names "
            "the ones that cannot, which will record the proxy as the attacker."
        )
        proxy = p.ask(
            "Address or network of the reverse proxy",
            cur.proxy_address if cur else "",
            _network_check,
        )
    p.para(
        "Decoy addresses are recorded in sensor.toml; this version binds decoys on every "
        "address of the host."
    )
    addrs = p.ask(
        "Addresses the decoys answer on, comma-separated, or 'all'",
        ",".join(cur.decoy_addresses) if cur and cur.decoy_addresses else "all",
        _addresses_check,
    )
    mgmt = _management_interfaces(p, cur, interfaces)
    return SensorConfig(
        presented_name=name,
        exposure=exposure,
        proxy_address=proxy,
        decoy_addresses=() if addrs == "all" else tuple(a.strip() for a in addrs.split(",")),
        management_interfaces=mgmt,
    )


# ------------------------------------------------------------------ step 2


def _ordered(names: set[str], first: tuple[str, ...] = ()) -> tuple[str, ...]:
    """The current order of decoys already chosen, then new ones in manifest order: a re-run
    where only Enter is pressed writes the same file."""
    kept = [d for d in first if d in names]
    return (*kept, *(hp.name for hp in HONEYPOTS if hp.name in names and hp.name not in kept))


def _profile_members(key: str) -> list[Honeypot]:
    # The monolith shares its protocol ports with the single decoys of several profiles; a
    # profile never adds it, it is chosen on its own.
    return [hp for hp in HONEYPOTS if hp.profile == key and hp.name != model.MONOLITH]


def _shared_forwards(hps: list[Honeypot]) -> list[tuple[str, list[str]]]:
    """``[("443/tcp", [decoys forwarded from it])]`` where more than one decoy wants a
    firewalld forward from the same protocol port (bound != protocol port)."""
    wants: dict[str, list[str]] = {}
    for hp in hps:
        for bound, public in hp.port_map:
            if bound != public:
                names = wants.setdefault(f"{public}/{hp.transport}", [])
                if hp.name not in names:
                    names.append(hp.name)
    return [(port, names) for port, names in wants.items() if len(names) > 1]


def _decoy_problems(base: SensorConfig, decoys: tuple[str, ...], listening: Listening) -> list[str]:
    cfg = replace(base, decoys=decoys)
    return [x for x in model.validate(cfg, listening=listening(cfg)) if x.startswith("decoys")]


def _show_profiles(p: _Prompt, keys: list[str]) -> None:
    p.say("Profiles (a profile adds its decoys; single decoys can be added or removed next):")
    for i, key in enumerate(keys, start=1):
        members = _profile_members(key)
        body = ", ".join(f"{hp.name} {_ports(hp)}" for hp in members)
        p.say(
            textwrap.fill(
                f"{i}. {PROFILES[key]}: {body}",
                WIDTH,
                initial_indent="  ",
                subsequent_indent="     ",
            )
        )
        for port, names in _shared_forwards(members):
            p.say(
                textwrap.fill(
                    f"(with firewalld forwards, {' and '.join(names)} cannot all be exposed on "
                    f"{port}; you choose which keeps it later)",
                    WIDTH,
                    initial_indent="     ",
                    subsequent_indent="     ",
                )
            )
    if model.MONOLITH in BY_NAME:
        p.para(
            f"The monolith '{model.MONOLITH}' shares ports with single decoys; it is in no "
            "profile and can only be chosen on its own, below."
        )


def _show_decoys(p: _Prompt, selected: set[str]) -> None:
    p.say("Decoys ([x] = selected):")
    cells = [
        f"[{'x' if hp.name in selected else ' '}] {i:>2}. {hp.name:<{_NAME_WIDTH}}{_ports(hp)}"
        for i, hp in enumerate(HONEYPOTS, start=1)
    ]
    row: list[str] = []
    for cell in cells:  # two to a line where both fit in WIDTH, otherwise one
        if row and (len(row) == 2 or len(cell) > 48 or len(row[0]) > 48):
            p.say("  " + "".join(f"{c:<48}" for c in row).rstrip())
            row = []
        row.append(cell)
    if row:
        p.say("  " + "".join(f"{c:<48}" for c in row).rstrip())
    p.say(f"  {len(selected)} selected. A number or a name toggles; +name adds, -name removes.")


def _toggle_check(text: str) -> str | None:
    if text == "done":
        return None
    for item in (x.strip() for x in text.split(",")):
        ref = item.lstrip("+-")
        if not (ref.isdigit() and 1 <= int(ref) <= len(HONEYPOTS)) and ref not in BY_NAME:
            return f"{item!r}: unknown decoy (a number 1-{len(HONEYPOTS)} or a name)"
    return None


def _toggle(selected: set[str], answer: str) -> None:
    for item in (x.strip() for x in answer.split(",")):
        sign = item[0] if item[0] in "+-" else ""
        ref = item.lstrip("+-")
        name = HONEYPOTS[int(ref) - 1].name if ref.isdigit() else ref
        if sign == "+" or (not sign and name not in selected):
            selected.add(name)
        else:
            selected.discard(name)


def _step2(
    p: _Prompt, cur: SensorConfig | None, base: SensorConfig, listening: Listening
) -> tuple[str, ...]:
    p.say("")
    p.say("Step 2 of 4 - the decoy set")
    selected = {d for d in cur.decoys if d in BY_NAME} if cur else set()
    keys = list(PROFILES)
    _show_profiles(p, keys)

    def profiles_check(text: str) -> str | None:
        if text == "none":
            return None
        for item in (x.strip() for x in text.split(",")):
            if not (item.isdigit() and 1 <= int(item) <= len(keys)) and item not in PROFILES:
                return f"{item!r} is not a profile number (1-{len(keys)})"
        return None

    chosen = p.ask("Profiles to add, numbers comma-separated, or 'none'", "none", profiles_check)
    if chosen != "none":
        for item in (x.strip() for x in chosen.split(",")):
            key = keys[int(item) - 1] if item.isdigit() else item
            selected |= {hp.name for hp in _profile_members(key)}

    while True:
        _show_decoys(p, selected)
        answer = p.ask(
            "Decoys to add or remove, numbers or names comma-separated, Enter when done",
            "done",
            _toggle_check,
        )
        if answer != "done":
            _toggle(selected, answer)
            continue
        decoys = _ordered(selected, cur.decoys if cur else ())
        problems = _decoy_problems(base, decoys, listening)
        if not problems:
            return decoys
        p.say("  This set cannot be used:")
        for problem in problems:
            p.say(f"    {problem}")


# ------------------------------------------------------------------ step 3


def _certificates(
    p: _Prompt, cur: SensorConfig | None, decoys: tuple[str, ...]
) -> dict[str, CertChoice]:
    out: dict[str, CertChoice] = {}
    for name in cur.certificates if cur else {}:
        if name in BY_NAME and name not in decoys:
            p.say(f"  certificate choice for {name} dropped: {name} is no longer selected")
    tls = [BY_NAME[d] for d in decoys if BY_NAME[d].certs]
    if tls:
        p.para(
            "Certificates are generated per installation, never shipped: a common name that "
            "is the same on every sensor is a signature an attacker can search for."
        )
    for hp in tls:
        old = (cur.certificates.get(hp.name) if cur else None) or CertChoice()
        mode = p.choose(f"Certificate for {hp.name}", _CERT_TEXT, old.mode)
        if mode == "generate":
            out[hp.name] = CertChoice()
            continue
        crt = p.ask(
            f"Path of the certificate to import for {hp.name}", old.import_cert, _file_check
        )
        key = p.ask("Path of its private key", old.import_key, _file_check)
        out[hp.name] = CertChoice("import", crt, key)
    if any(d in _PANOS_DECOYS for d in decoys):
        p.para(
            "PAN-OS: its management certificate and SSH host key are generated on this host, "
            "per installation, because the decoy does not create them itself."
        )
    return out


def _llm(p: _Prompt, cur: SensorConfig | None, probe: OllamaProbe) -> LlmChoice:
    old = cur.llm if cur else LlmChoice()
    p.para(
        "The LLM decoy's persona: keep 'generated' and a name is made up on this host, so no "
        "two sensors look alike."
    )

    def persona(question: str, value: str) -> str:
        got = p.ask(question, value or GENERATED, _plain_text)
        return "" if got == GENERATED else got

    company = persona("Company the LLM assistant claims", old.persona_company)
    assistant = persona("Name of the assistant", old.persona_assistant)
    model_name = persona("Model name it reports", old.persona_model)
    p.say("What answers the attackers' prompts:")
    backend = p.choose("LLM backend", _BACKEND_TEXT, old.backend)
    if backend != "ollama":
        return LlmChoice(company, assistant, model_name, backend)
    url = old.ollama_url
    if url and url_problem(url):
        # Never offer a refused URL as the default: it may carry the very secret it was refused for.
        p.say("  The stored Ollama URL was not accepted and must be entered again.")
        url = ""
    while True:
        url = p.ask("Ollama URL, e.g. http://192.0.2.50:11434", url, _url_check)
        reason = probe(url)
        if reason is None:
            p.say(f"  {url} answered.")
            break
        p.para(
            f"The endpoint did not answer: {reason}. The decoy still records; it answers "
            "from templates until the endpoint works."
        )
        if p.yes_no("Keep this endpoint anyway", True):
            break
    ollama_model = p.ask("Ollama model", old.ollama_model, _plain_text)
    return LlmChoice(company, assistant, model_name, backend, url, ollama_model)


def _management_port(p: _Prompt, base: SensorConfig, listening: Listening, current: int) -> int:
    p.para(
        "Choose the port the real sshd moves to. There is no default: 60443 is the API, and "
        "a port a decoy or another service holds would lock you out."
        + (f" It is {current} now; type it again to keep it." if current else "")
    )

    def check(text: str) -> str | None:
        if not text.isdigit() or not 1 <= int(text) <= 65535:
            return f"management_port: {text!r} is not a port (1-65535)"
        cfg = replace(base, management_port=int(text))
        problems = [
            x for x in model.validate(cfg, listening=listening(cfg))
            if x.startswith("management_port")
        ]  # fmt: skip
        return "\n".join(problems) or None

    return int(p.ask("Port the real sshd moves to", "", check))


def _who_wants(names: list[str], port: str) -> str:
    if len(names) == 2:
        return f"{names[0]} and {names[1]} both want {port} forwarded"
    return f"{', '.join(names[:-1])} and {names[-1]} all want {port} forwarded"


def _resolve_forwards(p: _Prompt, decoys: list[str]) -> bool:
    """With firewalld forwards on, one decoy per protocol port. The operator chooses which
    keeps each shared port, or not to open firewalld; returns whether firewalld stays on."""
    while True:
        clashes = _shared_forwards([BY_NAME[d] for d in decoys])
        if not clashes:
            return True
        port, names = clashes[0]
        p.say(f"  decoys: {_who_wants(names, port)}; choose one")
        options = {
            name: f"keep {name} on {port}; remove {', '.join(n for n in names if n != name)}"
            for name in names
        }
        options["no-firewall"] = "keep them all; do not open firewalld"
        choice = p.choose(f"{port}: which keeps it", options, "")
        if choice == "no-firewall":
            return False
        for name in names:
            if name != choice:
                decoys.remove(name)


_NO_PORT_22_NOTICE = "  no selected decoy needs port 22: sshd will not be moved"


def _hardening(
    p: _Prompt, cur: SensorConfig | None, base: SensorConfig, listening: Listening
) -> tuple[Hardening, int, tuple[str, ...]]:
    old = cur.hardening if cur else Hardening()
    mp = cur.management_port if cur else 0
    p.say("Host hardening (this is your host: nothing here happens unless you say yes):")
    wants_22 = [d for d in base.decoys if render._wants_ssh_port(BY_NAME[d])]
    move = False
    if not wants_22 and old.move_sshd:
        p.say(_NO_PORT_22_NOTICE)
    if wants_22:
        p.para(
            f"{', '.join(wants_22)} can have port 22 only if the real sshd moves to another "
            "port. The move has two phases: sshd first listens on both ports and you log in "
            "on the new one from a second terminal; only then is port 22 dropped, with an "
            "automatic revert if the final check fails. Without the move, port 22 stays with "
            "sshd and the decoy listens on its bound port only; if an earlier run moved sshd, "
            "it is moved back the same way (you log in on 22 before the management port's Port "
            "line goes), and the management port stays open in firewalld until you close it."
        )
        move = p.yes_no("Move the real sshd off port 22", old.move_sshd)
        if move:
            moving = replace(base, hardening=Hardening(move_sshd=True))
            mp = _management_port(p, moving, listening, mp)
    p.para(
        "firewalld: a forward for each decoy whose protocol port differs from the port it "
        "binds (the bound port itself stays closed); a port is opened only for decoys that "
        "bind their protocol port directly. Without this the decoys answer only on their "
        "bound ports, or wherever your own firewall sends the traffic."
    )
    fw = p.yes_no("Open the decoy ports in firewalld", old.open_firewall)
    decoys = list(base.decoys)
    if fw:
        fw = _resolve_forwards(p, decoys)
    if move and not any(render._wants_ssh_port(BY_NAME[d]) for d in decoys):
        move = False  # the collision choice removed the last decoy that wanted port 22
        p.say(_NO_PORT_22_NOTICE)
    return Hardening(move_sshd=move, open_firewall=fw), mp, tuple(decoys)


def _features(p: _Prompt, cur: SensorConfig | None) -> Features:
    old = cur.features if cur else Features()
    p.say("Optional features:")
    p.say("  TTL / OS fingerprint deception: answer with the TTL and window of the persona's OS.")
    p.say("  It needs the eBPF bindings (bcc) for the sensor's Python. Where they are missing")
    p.say("  (Rocky 9: python3-bcc serves Python 3.9 only), setup refuses it: answer no.")
    ttl = p.yes_no("Turn on TTL / OS fingerprint deception", old.ttl_deception)
    p.say("  AI analysis: a backend name, as the analyzer knows it, turns it on.")

    def backend_check(text: str) -> str | None:
        if text == "off" or render._SAFE_NAME.fullmatch(text):
            return None
        return f"{text!r} is not a plain name"

    ai = p.ask("AI analysis backend name, or 'off'", old.ai_backend or "off", backend_check)
    p.say("  Retention: events older than this are archived and removed.")
    days = int(p.ask("Days to keep events", str(old.retention_days), _int_check(1)))
    p.say("  Updates of the sensor packages: the choice is recorded, not applied by this version.")
    p.say("  Nothing downloads or installs updates: run dnf upgrade, then honeylens-setup apply.")
    policy = p.choose("Update policy", _POLICY_TEXT, old.update_policy)
    return Features(ttl, "" if ai == "off" else ai, days, policy)


def _step3(
    p: _Prompt,
    cur: SensorConfig | None,
    base: SensorConfig,
    listening: Listening,
    probe: OllamaProbe,
) -> SensorConfig:
    p.say("")
    p.say("Step 3 of 4 - what the chosen decoys need")
    decoys = base.decoys
    certs = _certificates(p, cur, decoys)
    # Not asked = kept as it was: a setting is never lost because its decoy is off for now.
    canary = cur.waf_canary if cur else WafCanary()
    if any(BY_NAME[d].waf_canary for d in decoys):
        p.para(
            "WAF canary: the web decoys answer with a response header naming an invented WAF "
            "vendor, chosen once and pinned, the same on every web decoy of this host. It is "
            "passive; nothing else is offered."
        )
        canary = WafCanary(enabled=p.yes_no("Turn the WAF canary on", canary.enabled))
    llm = cur.llm if cur else LlmChoice()
    if any(d in _LLM_DECOYS for d in decoys):
        llm = _llm(p, cur, probe)
    vendors = [d for d in decoys if d in _VENDOR_DECOYS]
    if vendors:
        p.para(
            f"Vendor ingest: {', '.join(vendors)} write their own log format; their ingest "
            "timers and log paths are enabled with them (without those the decoy runs and "
            "nothing is stored)."
        )
    base = replace(base, certificates=certs, waf_canary=canary, llm=llm)
    hardening, mp, decoys = _hardening(p, cur, base, listening)
    features = _features(p, cur)
    return replace(
        base,
        decoys=decoys,
        certificates={k: v for k, v in certs.items() if k in decoys},
        hardening=hardening,
        management_port=mp,
        features=features,
    )


# ------------------------------------------------------------------ entry point


def _review(
    p: _Prompt, cur: SensorConfig, listening: Listening, interfaces: frozenset[str]
) -> SensorConfig:
    """Validate the current file before the first question. Unknown decoy or certificate
    names are dropped only with the operator's yes; other problems are asked again."""
    problems = model.validate(cur, listening=listening(cur), interfaces=interfaces)
    if not problems:
        return cur
    p.say("The current sensor.toml has problems:")
    for problem in problems:
        if "unknown decoy" in problem:
            p.say(f"  {problem}")
        else:
            p.para(f"{problem} (will be asked again)")
    gone_d = [d for d in cur.decoys if d not in BY_NAME]
    gone_c = [c for c in cur.certificates if c not in BY_NAME]
    if not gone_d and not gone_c:
        return cur
    parts = []
    if gone_d:
        parts.append(f"decoys {', '.join(gone_d)}")
    if gone_c:
        parts.append(f"certificate choices for {', '.join(gone_c)}")
    p.para(f"These names are not decoys of this release and will be dropped: {'; '.join(parts)}.")
    if not p.yes_no("Continue and drop these", False):
        raise Refused
    return replace(
        cur,
        decoys=tuple(d for d in cur.decoys if d in BY_NAME),
        certificates={k: v for k, v in cur.certificates.items() if k in BY_NAME},
    )


def ask(
    current: SensorConfig | None,
    *,
    read: Read,
    write: Write,
    listening: Listening = lambda cfg: frozenset(),
    probe_ollama: OllamaProbe = probe_ollama,
    hostname: str = "",
    interfaces: Interfaces | None = None,
) -> SensorConfig:
    """Steps 1-3. ``current`` supplies the defaults (None on a first run). ``listening`` gives
    the ports the host holds for a candidate configuration (``apply.host_listening``);
    ``hostname`` is the real host name the presented name must differ from; ``interfaces``
    maps each of the host's interfaces to its usable addresses (``()``: none) or to the reason
    netif refused it (a leased or auto-configured address)."""
    p = _Prompt(read, write)
    if current is not None:
        current = _review(p, current, listening, frozenset(interfaces or {}))
    base = _step1(p, current, hostname or socket.gethostname(), interfaces or {})
    decoys = _step2(p, current, base, listening)
    return _step3(p, current, replace(base, decoys=decoys), listening, probe_ollama)
