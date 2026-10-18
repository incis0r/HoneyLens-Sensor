"""``interview.ask``: the four-step plain-text interview that produces a SensorConfig.

Every test scripts the operator: ``Operator`` answers each prompt from a table of prompt
fragments (a list answers successive matches); an unmatched prompt gets Enter (the default).
"""

from __future__ import annotations

import urllib.error
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from honeylens.honeypots.manifest import BY_NAME, HONEYPOTS, PROFILES
from honeylens.setup import interview, model
from honeylens.setup.model import CertChoice, Hardening, LlmChoice, SensorConfig, WafCanary

NAME = "Name the decoys present"
EXPOSURE = "Exposure"
PROXY = "Address or network of the reverse proxy"
PROFILES_Q = "Profiles to add"
DECOYS_Q = "Decoys to add or remove"
CERT = "Certificate for"
CANARY = "Turn the WAF canary on"
COMPANY = "Company the LLM assistant claims"
BACKEND = "LLM backend"
OLLAMA_URL = "Ollama URL"
OLLAMA_MODEL = "Ollama model"
KEEP_ENDPOINT = "Keep this endpoint"
MOVE = "Move the real sshd off port 22"
MGMT = "Port the real sshd moves to"
FIREWALL = "Open the decoy ports in firewalld"
MGMT_IF = "Management services (API/WebUI and SSH) listen on"
HOST_IFACES: dict[str, tuple[str, ...] | str] = {
    "eth0": ("192.0.2.20",),
    "em0.vlan12": ("198.51.100.4", "2001:db8::4"),
    "eth2.200": (),
    "lo": (),  # netif never offers a loopback address
    # netif refused it: the reason is shown and given when it is chosen
    "eth3": "interface 'eth3': 192.0.2.77 is leased or auto-configured (DHCP, SLAAC ...)",
}


class Operator:
    """``read`` for the interview. ``answers`` maps a prompt fragment to one answer or a list
    (consumed in order, then Enter). Unmatched prompts get "" (Enter keeps the default)."""

    def __init__(self, answers: dict[str, str | list[str]] | None = None, limit: int = 300):
        self.answers = {
            k: list(v) if isinstance(v, list) else [v] for k, v in (answers or {}).items()
        }
        self.prompts: list[str] = []
        self.limit = limit

    def __call__(self, prompt: str) -> str:
        self.prompts.append(prompt)
        if len(self.prompts) > self.limit:
            raise AssertionError(f"interview loops; last prompts: {self.prompts[-5:]}")
        for fragment, queue in self.answers.items():
            if fragment in prompt and queue:
                return queue.pop(0)
        return ""

    def asked(self, fragment: str) -> list[str]:
        return [p for p in self.prompts if fragment in p]


class Screen:
    def __init__(self) -> None:
        self.lines: list[str] = []

    def __call__(self, text: str) -> None:
        self.lines += text.split("\n")

    @property
    def text(self) -> str:
        return "\n".join(self.lines)


def _ask(
    current: SensorConfig | None,
    answers: dict[str, str | list[str]],
    *,
    listening: frozenset[tuple[int, str]] = frozenset(),
    probe_ollama: Callable[[str], str | None] = lambda url: None,
    interfaces: dict[str, tuple[str, ...] | str] | None = None,
) -> tuple[SensorConfig, Operator, Screen]:
    op, screen = Operator(answers), Screen()
    cfg = interview.ask(
        current,
        read=op,
        write=screen,
        listening=lambda cfg: listening,
        probe_ollama=probe_ollama,
        hostname="realhost.example",
        interfaces=HOST_IFACES if interfaces is None else interfaces,
    )
    return cfg, op, screen


def _ports_of(name: str) -> str:
    hp = BY_NAME[name]
    return ",".join(map(str, hp.ports)) + f"/{hp.transport}"


def _profile_number(key: str) -> str:
    return str(list(PROFILES).index(key) + 1)


FULL = SensorConfig(
    presented_name="edge-gw-01",
    exposure="proxy",
    proxy_address="192.0.2.7",
    decoy_addresses=("192.0.2.10",),
    management_port=2222,
    decoys=("ssh", "nginx", "llm", "fortigate"),
    certificates={"nginx": CertChoice(mode="generate"), "fortigate": CertChoice()},
    waf_canary=WafCanary(enabled=True),
    llm=LlmChoice(persona_company="Acme", backend="ollama",
                  ollama_url="http://192.0.2.50:11434", ollama_model="llama3"),
    hardening=Hardening(move_sshd=True, open_firewall=True),
)  # fmt: skip


# ------------------------------------------------------------------ re-runnable


def test_current_answers_are_the_defaults_and_enter_keeps_them() -> None:
    # The management port has no default even on a re-run: it must be typed again.
    cfg, op, _ = _ask(FULL, {MGMT: "2222"})
    assert cfg == FULL
    assert any("[edge-gw-01]" in p for p in op.asked(NAME))
    assert any("[proxy]" in p for p in op.asked(EXPOSURE))
    assert any("[192.0.2.7]" in p for p in op.asked(PROXY))
    assert any("[Acme]" in p for p in op.asked(COMPANY))


def test_every_question_shows_its_default_in_brackets() -> None:
    _, op, _ = _ask(FULL, {MGMT: "2222"})
    assert op.prompts
    for prompt in op.prompts:
        assert "[" in prompt and prompt.rstrip().endswith("]:"), prompt


def test_output_is_ascii_and_at_most_100_columns() -> None:
    _, op, screen = _ask(None, {NAME: "edge-gw-01", PROFILES_Q: ",".join(
        _profile_number(k) for k in PROFILES if k != "services")})  # fmt: skip
    for line in [*screen.lines, *op.prompts]:
        assert line.isascii(), line
        assert len(line) <= 100, line


# ------------------------------------------------------------------ step 2: decoys


def test_profile_edge_selects_its_decoys_from_the_manifest() -> None:
    cfg, _, screen = _ask(None, {NAME: "edge-gw-01", PROFILES_Q: _profile_number("edge")})
    expected = tuple(hp.name for hp in HONEYPOTS if hp.profile == "edge")
    assert cfg.decoys == expected
    # Profiles are offered with their titles, decoys and ports.
    assert PROFILES["edge"] in screen.text
    assert "fortigate" in screen.text and "10443" in screen.text
    longest = max(BY_NAME, key=len)
    assert f"{longest}{_ports_of(longest)}" not in screen.text  # names never run into ports


def test_every_profile_title_from_the_manifest_is_offered() -> None:
    _, _, screen = _ask(None, {NAME: "edge-gw-01"})
    for title in PROFILES.values():
        assert title in screen.text


def test_individual_decoys_can_be_added_and_removed() -> None:
    cfg, _, _ = _ask(
        None, {NAME: "edge-gw-01", PROFILES_Q: _profile_number("remote"), DECOYS_Q: ["-rdp,+mysql"]}
    )
    remote = [hp.name for hp in HONEYPOTS if hp.profile == "remote" and hp.name != "rdp"]
    assert set(cfg.decoys) == {*remote, "mysql"}


def test_a_profile_never_adds_the_monolith() -> None:
    cfg, _, _ = _ask(None, {NAME: "edge-gw-01", PROFILES_Q: _profile_number("services")})
    assert model.MONOLITH not in cfg.decoys
    assert model.validate(cfg, listening=frozenset()) == []


def test_a_decoy_on_a_port_the_host_uses_is_refused_with_the_reason() -> None:
    cfg, op, screen = _ask(
        None,
        {NAME: "edge-gw-01", DECOYS_Q: ["+mysql", "", "-mysql"]},
        listening=frozenset({(3306, "tcp")}),
    )
    assert "mysql" not in cfg.decoys
    assert "3306/tcp, which the host already uses" in screen.text
    assert len(op.asked(DECOYS_Q)) == 4  # "done" was refused, and asked again


def test_an_unknown_decoy_name_is_re_asked() -> None:
    cfg, _, screen = _ask(None, {NAME: "edge-gw-01", DECOYS_Q: ["+nosuch", "+ssh"]})
    assert "nosuch" in screen.text and "unknown" in screen.text
    assert cfg.decoys == ("ssh",)


# ------------------------------------------------------------------ step 3: only what is needed


def test_no_certificate_canary_or_llm_question_without_a_decoy_that_needs_it() -> None:
    _, op, _ = _ask(None, {NAME: "edge-gw-01", DECOYS_Q: "+mysql"})
    for fragment in (CERT, CANARY, COMPANY, BACKEND, OLLAMA_URL, MOVE):
        assert op.asked(fragment) == [], fragment


def test_certificate_question_only_for_selected_tls_decoys() -> None:
    _, op, _ = _ask(None, {NAME: "edge-gw-01", DECOYS_Q: "+nginx,+mysql"})
    asked = op.asked(CERT)
    assert len(asked) == 1 and "nginx" in asked[0]


def test_canary_question_only_for_a_decoy_that_carries_it() -> None:
    carrier = next(hp.name for hp in HONEYPOTS if hp.waf_canary)
    cfg, op, _ = _ask(None, {NAME: "edge-gw-01", DECOYS_Q: f"+{carrier}", CANARY: "yes"})
    assert len(op.asked(CANARY)) == 1
    assert cfg.waf_canary.enabled


def test_llm_questions_only_for_the_llm_decoy() -> None:
    cfg, op, _ = _ask(None, {NAME: "edge-gw-01", DECOYS_Q: "+llm", COMPANY: "Initech"})
    assert op.asked(BACKEND)
    assert cfg.llm.persona_company == "Initech"
    assert cfg.llm.backend == "canned"


def test_importing_a_certificate_asks_for_existing_files(tmp_path: Path) -> None:
    crt, key = tmp_path / "c.pem", tmp_path / "k.pem"
    crt.write_text("x")
    key.write_text("x")
    cfg, _, screen = _ask(
        None,
        {
            NAME: "edge-gw-01",
            DECOYS_Q: "+nginx",
            CERT: "import",
            "Path of the certificate": [str(tmp_path / "missing.pem"), str(crt)],
            "Path of its private key": str(key),
        },
    )
    assert cfg.certificates["nginx"] == CertChoice("import", str(crt), str(key))
    assert "missing.pem" in screen.text and "no such file" in screen.text


def test_vendor_ingest_is_explained_when_a_vendor_decoy_is_chosen() -> None:
    _, _, screen = _ask(None, {NAME: "edge-gw-01", DECOYS_Q: "+fortigate"})
    assert "ingest" in screen.text.lower()


# ------------------------------------------------------------------ Ollama (ruling 6)


def test_ollama_endpoint_is_tested_and_an_unreachable_one_is_kept() -> None:
    probed: list[str] = []

    def probe(url: str) -> str | None:
        probed.append(url)
        return "connection refused"

    cfg, _, screen = _ask(
        None,
        {
            NAME: "edge-gw-01",
            DECOYS_Q: "+llm",
            BACKEND: "ollama",
            OLLAMA_URL: "http://192.0.2.50:11434",
            OLLAMA_MODEL: "llama3",
            KEEP_ENDPOINT: "yes",
        },
        probe_ollama=probe,
    )
    assert probed == ["http://192.0.2.50:11434"]
    assert "did not answer" in screen.text and "connection refused" in screen.text
    assert cfg.llm.backend == "ollama"
    assert cfg.llm.ollama_url == "http://192.0.2.50:11434"


def test_an_unreachable_endpoint_can_be_changed() -> None:
    cfg, _, _ = _ask(
        None,
        {
            NAME: "edge-gw-01",
            DECOYS_Q: "+llm",
            BACKEND: "ollama",
            OLLAMA_URL: ["http://192.0.2.50:11434", "http://192.0.2.51:11434"],
            OLLAMA_MODEL: "llama3",
            KEEP_ENDPOINT: "no",
        },
        probe_ollama=lambda url: None if url.endswith(".51:11434") else "timed out",
    )
    assert cfg.llm.ollama_url == "http://192.0.2.51:11434"


@pytest.mark.parametrize("url", ["file:///etc/passwd", "ftp://192.0.2.50/", "192.0.2.50:11434"])
def test_only_http_and_https_endpoints_are_accepted(url: str) -> None:
    probed: list[str] = []
    cfg, _, screen = _ask(
        None,
        {
            NAME: "edge-gw-01",
            DECOYS_Q: "+llm",
            BACKEND: "ollama",
            OLLAMA_URL: [url, "https://ollama.example:11434"],
            OLLAMA_MODEL: "llama3",
        },
        probe_ollama=lambda u: probed.append(u),  # type: ignore[func-returns-value]
    )
    assert probed == ["https://ollama.example:11434"]
    assert "http:// or https://" in screen.text
    assert cfg.llm.ollama_url == "https://ollama.example:11434"


def test_default_ollama_probe_asks_api_tags(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[tuple[str, float]] = []

    class Resp:
        status = 200

        def __enter__(self) -> Resp:
            return self

        def __exit__(self, *a: object) -> None:
            return None

    class Opener:
        def open(self, req: object, timeout: float) -> Resp:
            seen.append((req.full_url, timeout))  # type: ignore[attr-defined]
            return Resp()

    monkeypatch.setattr(interview, "_opener", Opener)
    assert interview.probe_ollama("http://192.0.2.50:11434/") is None
    assert seen[0][0] == "http://192.0.2.50:11434/api/tags"
    assert seen[0][1] <= 5


def test_default_ollama_probe_reports_an_unreachable_endpoint(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class Opener:
        def open(self, req: object, timeout: float) -> None:
            raise urllib.error.URLError("connection refused")

    monkeypatch.setattr(interview, "_opener", Opener)
    assert "connection refused" in (interview.probe_ollama("http://192.0.2.50:11434") or "")


def test_default_ollama_probe_refuses_other_schemes() -> None:
    assert interview.probe_ollama("file:///etc/passwd") is not None


# ------------------------------------------------------------------ hardening (ruling 4)


def test_hardening_is_offered_explained_and_defaults_to_no() -> None:
    cfg, op, screen = _ask(None, {NAME: "edge-gw-01", DECOYS_Q: "+ssh"})
    assert any("[no]" in p for p in op.asked(MOVE))
    assert any("[no]" in p for p in op.asked(FIREWALL))
    assert "port 22" in screen.text
    assert cfg.hardening == Hardening(move_sshd=False, open_firewall=False)
    assert op.asked(MGMT) == []


@pytest.mark.parametrize("colliding", ["22", "60443", "30022"])
def test_management_port_has_no_default_and_a_colliding_value_is_re_asked(
    colliding: str,
) -> None:
    cfg, op, screen = _ask(
        None, {NAME: "edge-gw-01", DECOYS_Q: "+ssh", MOVE: "yes", MGMT: ["", colliding, "2222"]}
    )
    assert all("[no default]" in p for p in op.asked(MGMT))
    assert len(op.asked(MGMT)) == 3
    assert "management_port" in screen.text
    assert cfg.management_port == 2222 and cfg.hardening.move_sshd


def test_management_port_in_use_on_the_host_is_re_asked() -> None:
    cfg, _, screen = _ask(
        None,
        {NAME: "edge-gw-01", DECOYS_Q: "+ssh", MOVE: "yes", MGMT: ["8022", "2222"]},
        listening=frozenset({(8022, "tcp")}),
    )
    assert "already in use" in screen.text
    assert cfg.management_port == 2222


def test_sshd_move_is_not_offered_without_a_decoy_for_port_22() -> None:
    cfg, op, _ = _ask(None, {NAME: "edge-gw-01", DECOYS_Q: "+mysql"})
    assert op.asked(MOVE) == []
    assert not cfg.hardening.move_sshd


# ------------------------------------------------------------------ input checks (ruling 5)


def test_a_bad_presented_name_is_re_asked_with_the_reason() -> None:
    cfg, op, screen = _ask(None, {NAME: ["", "bad name;rm", "realhost.example", "edge-gw-01"]})
    assert cfg.presented_name == "edge-gw-01"
    assert len(op.asked(NAME)) == 4
    assert "real" in screen.text


def test_proxy_exposure_requires_an_address() -> None:
    cfg, _, screen = _ask(
        None, {NAME: "edge-gw-01", EXPOSURE: "3", PROXY: ["not-an-ip", "192.0.2.0/24"]}
    )
    assert cfg.exposure == "proxy" and cfg.proxy_address == "192.0.2.0/24"
    assert "not an address" in screen.text


def test_leaving_proxy_exposure_clears_the_proxy_address() -> None:
    cfg, _, _ = _ask(FULL, {EXPOSURE: "public", MGMT: "2222"})
    assert cfg.exposure == "public" and cfg.proxy_address == ""


@pytest.mark.parametrize("exc", [EOFError, KeyboardInterrupt])
def test_eof_or_ctrl_c_at_any_prompt_aborts(exc: type[BaseException]) -> None:
    def read(prompt: str) -> str:
        raise exc

    with pytest.raises(interview.Aborted):
        interview.ask(None, read=read, write=lambda s: None, listening=lambda c: frozenset())


def test_result_is_valid_for_the_host() -> None:
    cfg, _, _ = _ask(
        replace(FULL, decoys=("ssh",), certificates={}), {MGMT: "2222", DECOYS_Q: "+nginx"}
    )
    assert model.validate(cfg, listening=frozenset()) == []
    assert set(cfg.certificates) <= {n for n in cfg.decoys if BY_NAME[n].certs}


# ------------------------------------------------------------------ fix round 1

DROP = "Continue and drop these"
KEEPS = "which keeps it"


def test_unknown_names_in_the_current_file_are_named_and_dropping_needs_a_yes() -> None:
    cur = replace(FULL, decoys=("ssh", "rpd"), certificates={"nosuch": CertChoice()})
    with pytest.raises(interview.Refused):
        _ask(cur, {MGMT: "2222"})  # Enter at DROP = the default, no


def test_the_drop_question_defaults_to_no_and_lists_what_goes() -> None:
    cur = replace(FULL, decoys=("ssh", "rpd"), certificates={"nosuch": CertChoice()})
    op, screen = Operator({MGMT: "2222"}), Screen()
    with pytest.raises(interview.Refused):
        interview.ask(cur, read=op, write=screen, listening=lambda c: frozenset(), hostname="h.x")
    assert len(op.asked(DROP)) == 1 and "[no]" in op.asked(DROP)[0]
    assert op.prompts[0] == op.asked(DROP)[0]  # before the first question
    assert "  decoys[1]: unknown decoy 'rpd'" in screen.lines
    assert "  certificates.nosuch: unknown decoy 'nosuch'" in screen.lines
    said = " ".join(ln.strip() for ln in screen.lines)
    assert "will be dropped: decoys rpd; certificate choices for nosuch." in said


def test_yes_drops_the_unknown_names_and_continues() -> None:
    cur = replace(FULL, decoys=("ssh", "rpd"), certificates={"nosuch": CertChoice()})
    cfg, _, _ = _ask(cur, {DROP: "yes", MGMT: "2222"})
    assert cfg.decoys == ("ssh",)
    assert "nosuch" not in cfg.certificates


def test_other_problems_in_the_current_file_will_be_asked_again() -> None:
    cur = replace(FULL, management_port=60443)
    cfg, op, screen = _ask(cur, {MGMT: "2222"})
    assert op.asked(DROP) == []
    assert any("60443" in ln and "will be asked again" in ln for ln in screen.lines)
    assert cfg.management_port == 2222


@pytest.mark.parametrize(
    "url",
    [
        "http://user:token@192.0.2.50:11434",
        "http://user@192.0.2.50:11434",
        "http://192.0.2.50:11434/?key=abc",
        "http://192.0.2.50:11434/#frag",
        "http://192.0.2.50:99999",
    ],
)
def test_an_ollama_url_with_credentials_query_or_fragment_is_refused(url: str) -> None:
    probed: list[str] = []
    cfg, _, screen = _ask(
        None,
        {
            NAME: "edge-gw-01",
            DECOYS_Q: "+llm",
            BACKEND: "ollama",
            OLLAMA_URL: [url, "http://192.0.2.50:11434"],
            OLLAMA_MODEL: "llama3",
        },
        probe_ollama=lambda u: probed.append(u),  # type: ignore[func-returns-value]
    )
    assert probed == ["http://192.0.2.50:11434"]
    assert cfg.llm.ollama_url == "http://192.0.2.50:11434"
    assert "token" not in screen.text or "credentials" in screen.text


@pytest.mark.parametrize(
    ("url", "target"),
    [
        ("http://192.0.2.50:11434", "http://192.0.2.50:11434/api/tags"),
        ("http://192.0.2.50:11434/", "http://192.0.2.50:11434/api/tags"),
        ("https://gw.example/ollama/", "https://gw.example/ollama/api/tags"),
    ],
)
def test_the_probe_url_is_built_from_the_parts(
    monkeypatch: pytest.MonkeyPatch, url: str, target: str
) -> None:
    seen: list[str] = []

    class Resp:
        status = 200

        def __enter__(self) -> Resp:
            return self

        def __exit__(self, *a: object) -> None:
            return None

    class Opener:
        def open(self, req: object, timeout: float) -> Resp:
            seen.append(req.full_url)  # type: ignore[attr-defined]
            return Resp()

    monkeypatch.setattr(interview, "_opener", Opener)
    assert interview.probe_ollama(url) is None
    assert seen == [target]


def _local_server(status: int, seen: list[str]) -> Any:
    import http.server
    import threading

    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            seen.append(self.path)
            self.send_response(status)
            self.send_header("Location", "/elsewhere")
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *a: object) -> None:
            return None

    server = http.server.HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def test_the_probe_opener_ignores_proxy_variables(monkeypatch: pytest.MonkeyPatch) -> None:
    import urllib.request as ur

    monkeypatch.setenv("http_proxy", "http://192.0.2.99:3128")
    monkeypatch.setenv("no_proxy", "")
    opener = interview._opener()
    assert not any(isinstance(h, ur.ProxyHandler) and h.proxies for h in opener.handlers)
    seen: list[str] = []
    server = _local_server(200, seen)
    try:
        assert interview.probe_ollama(f"http://127.0.0.1:{server.server_port}") is None
    finally:
        server.shutdown()
        server.server_close()
    assert seen == ["/api/tags"]  # reached directly, not through the proxy


def test_the_probe_does_not_follow_a_redirect() -> None:
    import http.server
    import threading

    followed: list[str] = []

    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            if self.path != "/api/tags":
                followed.append(self.path)
            self.send_response(302)
            self.send_header("Location", "/elsewhere")
            self.end_headers()

        def log_message(self, *a: object) -> None:
            return None

    server = http.server.HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        reason = interview.probe_ollama(f"http://127.0.0.1:{server.server_port}")
    finally:
        server.shutdown()
        server.server_close()
    assert reason is not None and "302" in reason
    assert followed == []


def test_a_profile_with_a_forward_collision_says_so() -> None:
    _, _, screen = _ask(None, {NAME: "edge-gw-01"})
    assert any(
        "netscaler" in ln and "sharepoint" in ln and "cannot all" in ln for ln in screen.lines
    ), screen.text


def test_a_forward_collision_after_the_firewalld_question_lets_the_operator_choose() -> None:
    cfg, op, screen = _ask(
        None,
        {
            NAME: "edge-gw-01",
            PROFILES_Q: _profile_number("edge"),
            FIREWALL: "yes",
            KEEPS: ["", "netscaler"],
        },
    )
    assert all("[no default]" in p for p in op.asked(KEEPS))
    assert "netscaler" in cfg.decoys and "sharepoint" not in cfg.decoys
    assert cfg.hardening.open_firewall
    assert model.validate(cfg, listening=frozenset()) == []
    assert "both want 443/tcp forwarded" in screen.text


def test_a_forward_collision_can_be_solved_by_not_opening_firewalld() -> None:
    cfg, _, _ = _ask(
        None,
        {NAME: "edge-gw-01", PROFILES_Q: _profile_number("edge"), FIREWALL: "yes",
         KEEPS: "no-firewall"},
    )  # fmt: skip
    assert {"netscaler", "sharepoint"} <= set(cfg.decoys)
    assert not cfg.hardening.open_firewall
    assert model.validate(cfg, listening=frozenset()) == []


def test_three_way_collision_is_walked_to_a_valid_configuration() -> None:
    cfg, _, _ = _ask(
        None,
        {
            NAME: "edge-gw-01",
            DECOYS_Q: "+netscaler,+sharepoint,+llm-tls",
            FIREWALL: "yes",
            KEEPS: ["sharepoint", "sharepoint"],
        },
    )
    assert cfg.hardening.open_firewall
    assert "sharepoint" in cfg.decoys
    assert model.validate(cfg, listening=frozenset()) == []


def test_a_dropped_sshd_move_is_said() -> None:
    cfg, _, screen = _ask(FULL, {DECOYS_Q: "-ssh"})
    assert not cfg.hardening.move_sshd
    assert "no selected decoy needs port 22: sshd will not be moved" in map(str.strip, screen.lines)


def test_dropped_certificate_choices_are_said() -> None:
    cfg, _, screen = _ask(FULL, {DECOYS_Q: "-nginx", MGMT: "2222"})
    assert "nginx" not in cfg.certificates
    assert any("nginx" in ln and "no longer selected" in ln for ln in screen.lines)


# ------------------------------------------------------------------ cleanup batch

MALFORMED = "http://[::1"
SECRET_URL = "http://user:SECRETTOKEN@192.0.2.50:11434"


def test_a_malformed_ipv6_url_is_a_refusal_not_a_crash() -> None:
    problem = interview.url_problem(MALFORMED)
    assert problem
    assert "::1" not in problem
    reason = interview.probe_ollama(MALFORMED)
    assert reason
    assert "::1" not in reason


def test_a_malformed_url_typed_in_the_interview_is_asked_again() -> None:
    cfg, _, screen = _ask(
        None,
        {
            NAME: "edge-gw-01",
            DECOYS_Q: "+llm",
            BACKEND: "ollama",
            OLLAMA_URL: [MALFORMED, "http://192.0.2.50:11434"],
            OLLAMA_MODEL: "llama3",
        },
    )
    assert cfg.llm.ollama_url == "http://192.0.2.50:11434"
    assert "::1" not in screen.text


def test_a_stored_url_the_check_refuses_is_never_shown_as_the_default() -> None:
    cur = replace(FULL, llm=replace(FULL.llm, ollama_url=SECRET_URL))
    cfg, op, screen = _ask(cur, {MGMT: "2222", OLLAMA_URL: "http://192.0.2.51:11434"})
    assert cfg.llm.ollama_url == "http://192.0.2.51:11434"
    assert "SECRETTOKEN" not in screen.text
    assert not any("SECRETTOKEN" in prompt for prompt in op.prompts)
    assert any("stored" in ln and "not accepted" in ln for ln in screen.lines)
    assert any("[none]" in prompt or "no default" in prompt for prompt in op.asked(OLLAMA_URL))


def test_a_stored_malformed_url_is_not_shown_either() -> None:
    cur = replace(FULL, llm=replace(FULL.llm, ollama_url=MALFORMED))
    cfg, op, screen = _ask(cur, {MGMT: "2222", OLLAMA_URL: "http://192.0.2.51:11434"})
    assert cfg.llm.ollama_url == "http://192.0.2.51:11434"
    assert MALFORMED not in screen.text
    assert not any(MALFORMED in prompt for prompt in op.prompts)


def test_a_collision_that_removes_the_last_port_22_decoy_clears_the_sshd_move(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    real = interview._shared_forwards

    def clash(hps):  # type: ignore[no-untyped-def]
        names = [hp.name for hp in hps]
        if "ssh" in names and "mysql" in names:
            return [("22/tcp", ["ssh", "mysql"])]
        return real(hps)

    monkeypatch.setattr(interview, "_shared_forwards", clash)
    cur = replace(
        FULL,
        decoys=("ssh", "mysql"),
        certificates={},
        llm=LlmChoice(),
        waf_canary=WafCanary(),
        hardening=Hardening(move_sshd=True),
    )
    cfg, _, screen = _ask(cur, {MGMT: "2222", MOVE: "yes", FIREWALL: "yes", KEEPS: "mysql"})
    assert cfg.decoys == ("mysql",)
    assert not cfg.hardening.move_sshd
    assert cfg.hardening.open_firewall
    assert "no selected decoy needs port 22: sshd will not be moved" in map(str.strip, screen.lines)


def test_the_firewalld_question_says_which_ports_are_forwarded_and_which_opened() -> None:
    """Review 2026-11-22: a forwarded decoy's bound port is not opened any more."""
    _, _, screen = _ask(None, {NAME: "edge-gw-01", PROFILES_Q: "1"})
    text = " ".join(screen.text.split())
    assert "and open those ports" not in text
    assert "protocol port differs from the port it binds" in text
    assert "opened only for decoys that bind their protocol port directly" in text


# ------------------------------------------------------------------ management interfaces


def test_management_interfaces_default_to_all() -> None:
    cfg, op, _ = _ask(None, {NAME: "edge-gw-01"})
    assert cfg.management_interfaces == ()
    (prompt,) = op.asked(MGMT_IF)
    assert prompt.endswith("[all]: ")


def test_the_host_interfaces_are_shown_with_their_addresses() -> None:
    _, _, screen = _ask(None, {NAME: "edge-gw-01"})
    assert any("eth0" in ln and "192.0.2.20" in ln for ln in screen.lines)
    assert any("em0.vlan12" in ln and "198.51.100.4, 2001:db8::4" in ln for ln in screen.lines)
    assert any("eth2.200" in ln and "no usable address" in ln for ln in screen.lines)
    assert any("eth3" in ln and "leased or auto-configured" in ln for ln in screen.lines)


def test_one_or_several_interfaces_with_spaces_around_commas() -> None:
    cfg, _, _ = _ask(None, {NAME: "edge-gw-01", MGMT_IF: " eth0 ,  em0.vlan12 "})
    assert cfg.management_interfaces == ("eth0", "em0.vlan12")


@pytest.mark.parametrize(
    ("bad", "reason"),
    [
        ("eth9", "does not exist"),
        ("lo", "loopback"),
        ("eth0,eth0", "listed twice"),
        ("-x", "not a valid interface name"),
        ("eth2.200", "no usable address"),
        ("eth0,", "not a valid interface name"),
        ("eth3", "192.0.2.77 is leased or auto-configured"),
    ],
)
def test_a_bad_answer_is_re_asked_with_the_reason(bad: str, reason: str) -> None:
    cfg, op, screen = _ask(None, {NAME: "edge-gw-01", MGMT_IF: [bad, "eth0"]})
    assert cfg.management_interfaces == ("eth0",)
    assert len(op.asked(MGMT_IF)) == 2
    assert reason in " ".join(screen.text.split())


def test_enter_keeps_the_current_interfaces() -> None:
    cur = replace(FULL, management_interfaces=("em0.vlan12", "eth0"))
    cfg, op, _ = _ask(cur, {MGMT: "2222"})
    assert cfg.management_interfaces == ("em0.vlan12", "eth0")
    (prompt,) = op.asked(MGMT_IF)
    assert "[em0.vlan12, eth0]" in prompt


def test_all_clears_the_interfaces() -> None:
    cur = replace(FULL, management_interfaces=("eth0",))
    cfg, _, _ = _ask(cur, {MGMT_IF: "all", MGMT: "2222"})
    assert cfg.management_interfaces == ()
