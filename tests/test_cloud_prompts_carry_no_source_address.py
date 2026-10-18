"""A prompt that leaves the sensor names the source by a pseudonym, not by its address.

The analysis design promised that source addresses never leave the operator's network. The
prompt sent to a cloud model carried the address as a field and, wherever the client had
written it, inside the payload as well. About one event in eight on the fleet is the
operators' own traffic, so their addresses went out too.
"""

from __future__ import annotations

import re

from honeylens.analysis.prompt_scrub import Scrubber

KEY = b"k" * 32
TOKEN = re.compile(r"SRC-[0-9a-f]{8}")


def test_the_address_is_replaced_and_the_token_is_stable() -> None:
    a = Scrubber(KEY).scrub("Source IP: 203.0.113.7", ["203.0.113.7"])
    assert "203.0.113.7" not in a and TOKEN.search(a)
    assert Scrubber(KEY).scrub("Source IP: 203.0.113.7", ["203.0.113.7"]) == a


def test_two_keys_give_two_tokens() -> None:
    a = Scrubber(KEY).scrub("203.0.113.7", ["203.0.113.7"])
    b = Scrubber(b"j" * 32).scrub("203.0.113.7", ["203.0.113.7"])
    assert a != b


def test_the_address_is_replaced_inside_the_payload_too() -> None:
    out = Scrubber(KEY).scrub(
        "X-Forwarded-For: 203.0.113.7\r\ncallback=http://203.0.113.7:8080/x", ["203.0.113.7"]
    )
    assert "203.0.113.7" not in out and len(TOKEN.findall(out)) == 2


def test_a_longer_address_that_contains_it_is_left_alone() -> None:
    out = Scrubber(KEY).scrub("peer 110.0.0.10 and 10.0.0.1 and 10.0.0.12", ["10.0.0.1"])
    assert "110.0.0.10" in out and "10.0.0.12" in out and " 10.0.0.1 " not in out


def test_an_address_of_someone_else_stays() -> None:
    out = Scrubber(KEY).scrub("wget http://198.51.100.9/x from 203.0.113.7", ["203.0.113.7"])
    assert "198.51.100.9" in out  # the dropper host is what the analysis is about


def test_the_sensor_does_not_name_itself() -> None:
    out = Scrubber(KEY, own_names=["gw-fw01.example", "198.51.100.20"]).scrub(
        "Host: GW-FW01.example\r\nto 198.51.100.20", []
    )
    assert "gw-fw01.example" not in out.lower() and "198.51.100.20" not in out
    assert out.count("sensor.invalid") == 2


def test_restore_puts_the_address_back() -> None:
    s = Scrubber(KEY)
    token = TOKEN.search(s.scrub("from 203.0.113.7", ["203.0.113.7"])).group()  # type: ignore[union-attr]
    assert s.restore(f"The source {token} is a scanner.") == "The source 203.0.113.7 is a scanner."


def test_restore_leaves_an_unknown_token_alone() -> None:
    assert Scrubber(KEY).restore("SRC-deadbeef did it") == "SRC-deadbeef did it"


def test_an_ipv6_source_in_either_spelling() -> None:
    out = Scrubber(KEY).scrub(
        "a 2001:db8::1 b 2001:0db8:0000:0000:0000:0000:0000:0001 c [2001:DB8::1]:443",
        ["2001:db8::1"],
    )
    assert "2001:db8::1" not in out.lower() and "2001:0db8" not in out
    assert len(set(TOKEN.findall(out))) == 1 and len(TOKEN.findall(out)) == 3


def test_what_is_not_an_address_does_not_break_it() -> None:
    s = Scrubber(KEY)
    assert s.scrub("12:34:56 and ::: and 999.1.1.1", ["not-an-address", ""]) == (
        "12:34:56 and ::: and 999.1.1.1"
    )


# --------------------------------------------------------------- the four places that send one

import json  # noqa: E402
from types import SimpleNamespace  # noqa: E402

import pytest  # noqa: E402

from honeylens import config  # noqa: E402
from honeylens.analysis import claude_analyzer as ca  # noqa: E402
from honeylens.analysis import openai_analyzer as oa  # noqa: E402

ADDRESS = "203.0.113.7"
EVENT = {
    "event_id": "e" * 32,
    "src_ip": f"{ADDRESS}/32",
    "src_port": 40000,
    "dst_port": 443,
    "protocol": "https",
    "source": "honeypot-http",
    "attack_types": "RCE",
    "payload": f"GET /x HTTP/1.1\r\nX-Forwarded-For: {ADDRESS}\r\n\r\n",
}


def _answer(prompt: str) -> str:
    """What a model might say back: it refers to the source by the name the prompt gave it."""
    seen = TOKEN.search(prompt)
    return json.dumps(
        {
            "classification": "SUSPICIOUS",
            "severity": "HIGH",
            "reasoning": f"The source {seen.group() if seen else ADDRESS} probed for RCE.",
        }
    )


@pytest.fixture
def claude(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    sent: list[str] = []

    def create(**kwargs):
        prompt = kwargs["messages"][0]["content"]
        sent.append(prompt)
        return SimpleNamespace(
            content=[SimpleNamespace(type="text", text=_answer(prompt))],
            usage=SimpleNamespace(input_tokens=1, output_tokens=1),
        )

    monkeypatch.setattr(ca, "USE_EXTERNAL_AI", True)
    monkeypatch.setattr(ca, "ANTHROPIC_API_KEY", "test-key")
    monkeypatch.setattr(ca, "check_budget", lambda: (True, ""))
    monkeypatch.setattr(ca, "_load_event", lambda event_id: dict(EVENT))
    monkeypatch.setattr(ca, "_record_cost", lambda *a, **k: None, raising=False)
    monkeypatch.setattr(
        ca, "_get_client", lambda: SimpleNamespace(messages=SimpleNamespace(create=create))
    )
    return sent


@pytest.fixture
def openai(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    sent: list[str] = []

    def call(model, system, prompt, max_tokens, stage=""):
        sent.append(prompt)
        return _answer(prompt), 1, 1

    monkeypatch.setattr(ca, "USE_EXTERNAL_AI", True)
    monkeypatch.setattr(oa, "OPENAI_API_KEY", "test-key")
    monkeypatch.setattr(ca, "check_budget", lambda: (True, ""))
    monkeypatch.setattr(ca, "_load_event", lambda event_id: dict(EVENT))
    monkeypatch.setattr(oa, "_backend_is_local", lambda stage: True)  # no budget in a test
    monkeypatch.setattr(oa, "OPENAI_TRIAGE_BASE_URL", "https://api.example-llm.com/v1")
    monkeypatch.setattr(oa, "OPENAI_DEEP_BASE_URL", "https://api.example-llm.com/v1")
    monkeypatch.setattr(oa, "_call_openai", call)
    return sent


def test_the_prompt_builder_scrubs_field_and_payload() -> None:
    prompt, scrubber = ca.build_cloud_prompt(dict(EVENT))
    assert ADDRESS not in prompt and len(TOKEN.findall(prompt)) >= 2
    assert scrubber is not None and ADDRESS in scrubber.restore(prompt)


def test_switched_off_the_prompt_is_what_it_was(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config, "AI_SCRUB_CLOUD_PROMPTS", False)
    prompt, scrubber = ca.build_cloud_prompt(dict(EVENT))
    assert scrubber is None and prompt == ca._build_prompt(dict(EVENT))


@pytest.mark.parametrize("call", ["triage_event", "analyze_event"])
def test_claude_gets_a_pseudonym_and_the_analyst_gets_the_address(call: str, claude) -> None:
    result = getattr(ca, call)(EVENT["event_id"], store=False)
    assert len(claude) == 1 and ADDRESS not in claude[0] and TOKEN.search(claude[0])
    assert ADDRESS in result["reasoning"] and not TOKEN.search(result["reasoning"])


@pytest.mark.parametrize("call", ["triage_event", "analyze_event"])
def test_a_remote_openai_backend_gets_a_pseudonym_too(call: str, openai) -> None:
    result = getattr(oa, call)(EVENT["event_id"], store=False)
    assert len(openai) == 1 and ADDRESS not in openai[0] and TOKEN.search(openai[0])
    assert ADDRESS in result["reasoning"] and not TOKEN.search(result["reasoning"])


@pytest.mark.parametrize("call", ["triage_event", "analyze_event"])
def test_a_backend_on_the_operators_network_keeps_the_address(
    call: str, openai, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(oa, "OPENAI_TRIAGE_BASE_URL", "http://10.20.30.40/v1")
    monkeypatch.setattr(oa, "OPENAI_DEEP_BASE_URL", "http://10.20.30.40/v1")
    getattr(oa, call)(EVENT["event_id"], store=False)
    assert ADDRESS in openai[0]


# ------------------------------------------------- other spellings, and who counts as "local"


@pytest.mark.parametrize(
    "spelling",
    [
        "v=1.203.0.113.7",  # preceded by a dot: not a clean address token, still the address
        "203.0.113.7.example.net",
        "203%2E0%2E113%2E7",
        "203%2e0%2e113%2e7",
        "host-203-0-113-7.dyn.example",
        "203_0_113_7",
        "7.113.0.203.in-addr.arpa",
        "ip=3405803783",  # the same address as one decimal number
        "0xcb007107",
        "203.000.113.007",
    ],
)
def test_the_address_in_another_spelling_goes_too(spelling: str) -> None:
    s = Scrubber(KEY)
    out = s.scrub(f"GET /?{spelling} HTTP/1.1", [ADDRESS])
    assert TOKEN.search(out), out
    assert spelling not in out


@pytest.mark.parametrize(
    "other",
    ["1203-0-113-70", "13405803783", "34058037830", "203.0.113.70", "1203.0.113.7", "0xcb0071070"],
)
def test_a_longer_number_that_only_contains_it_stays(other: str) -> None:
    assert Scrubber(KEY).scrub(f"id {other} end", [ADDRESS]) == f"id {other} end"


def test_every_spelling_shares_a_token_and_comes_back_as_it_was_written() -> None:
    """One source, one name for the model; but what is stored must be what the client sent.
    A dashed host name or a reversed pointer is the attacker's literal, not ours to rewrite."""
    s = Scrubber(KEY)
    text = "a 203.0.113.7 b 203%2E0%2E113%2E7 c 203-0-113-7.oast.example d 7.113.0.203.in-addr.arpa"
    out = s.scrub(text, [ADDRESS])
    assert len(set(TOKEN.findall(out))) == 1 and len(TOKEN.findall(out)) == 4
    assert s.restore(out) == text


def test_a_number_that_merely_equals_the_address_is_not_damaged_in_what_is_stored() -> None:
    s = Scrubber(KEY)
    text = "Content-Length: 3405803783"
    assert s.restore(s.scrub(text, [ADDRESS])) == text


def test_the_model_quoting_the_bare_token_gets_the_address() -> None:
    s = Scrubber(KEY)
    out = s.scrub("from 203-0-113-7.dyn.example", [ADDRESS])
    bare = TOKEN.search(out).group()  # type: ignore[union-attr]
    assert s.restore(f"{bare} is a scanner") == f"{ADDRESS} is a scanner"


V6 = "2001:db8::1"


@pytest.mark.parametrize(
    "text",
    [
        f"X-Forwarded-For:{V6}",
        f"ip:{V6}",
        f"{V6}:8080",
        "for=2001%3Adb8%3A%3A1",
        "2001:0DB8:0000:0000:0000:0000:0000:0001",
        "2001:db8:0:0:0:0:0:1",
        f"[{V6}]:443",
    ],
)
def test_an_ipv6_source_next_to_a_colon_or_encoded_goes_too(text: str) -> None:
    s = Scrubber(KEY)
    out = s.scrub(text, [V6])
    assert TOKEN.search(out), out
    assert "db8" not in out.lower()
    assert s.restore(out) == text


@pytest.mark.parametrize("other", ["2001:db8::10", "12001:db8::1", "2001:db8::1f"])
def test_another_ipv6_address_that_contains_it_stays(other: str) -> None:
    assert Scrubber(KEY).scrub(f"to {other} end", [V6]) == f"to {other} end"


def test_a_mapped_source_is_the_ipv4_address() -> None:
    out = Scrubber(KEY).scrub(
        "a 203.0.113.7 b ::ffff:203.0.113.7 c ::ffff:cb00:7107", ["::ffff:203.0.113.7"]
    )
    assert "203.0.113.7" not in out and "cb00:7107" not in out
    assert len(set(TOKEN.findall(out))) == 1 and len(TOKEN.findall(out)) == 3


@pytest.mark.parametrize("spelling", ["203%252E0%252E113%252E7", "203[.]0[.]113[.]7"])
def test_double_encoded_and_defanged_go_too(spelling: str) -> None:
    out = Scrubber(KEY).scrub(f"x {spelling} y", [ADDRESS])
    assert TOKEN.search(out) and spelling not in out


@pytest.mark.parametrize("name", ["prod", "sensor-a", "sensor", "gw"])
def test_a_short_host_name_is_not_hunted_through_the_payload(name: str) -> None:
    """A sensor called ``prod`` must not turn ``GET /prod/.env`` into something else."""
    text = f"GET /{name}/.env HTTP/1.1\r\nHost: {name}\r\n\r\n{name}.php"
    assert Scrubber(KEY, own_names=[name]).scrub(text, []) == text


def test_the_sensors_full_name_comes_back_in_what_is_stored() -> None:
    s = Scrubber(KEY, own_names=["gw-fw01.corp.example"])
    out = s.scrub("Host: gw-fw01.corp.example", [])
    assert "gw-fw01" not in out
    assert s.restore(out) == "Host: gw-fw01.corp.example"


@pytest.mark.parametrize(
    "url, local",
    [
        ("http://127.0.0.1:8000/v1", True),
        ("http://localhost:11434/v1", True),
        ("http://10.20.30.40/v1", True),
        ("http://[::1]:8000/v1", True),
        ("", False),  # the default endpoint is the vendor's
        ("https://api.example-llm.com/v1", False),
        ("https://llm.corp.example/v1", False),  # a name proves nothing about where it leads
        ("https://203.0.113.50/v1", False),
        ("not a url", False),
    ],
)
def test_only_an_address_on_the_operators_network_keeps_the_real_one(
    url: str, local: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(oa, "OPENAI_TRIAGE_BASE_URL", url)
    monkeypatch.setattr(oa, "OPENAI_DEEP_BASE_URL", url)
    for stage in ("triage", "deep"):
        prompt, scrubber = oa._prompt_for(stage, dict(EVENT))
        assert (ADDRESS in prompt) is local
        assert (scrubber is None) is local


def test_the_budget_override_does_not_switch_scrubbing_off(monkeypatch: pytest.MonkeyPatch) -> None:
    """OPENAI_BACKEND_LOCAL says "do not bill this endpoint". It is one flag for both stages
    and says nothing about where a prompt travels."""
    monkeypatch.setattr(oa, "OPENAI_BACKEND_LOCAL", True)
    monkeypatch.setattr(oa, "OPENAI_TRIAGE_BASE_URL", "")
    monkeypatch.setattr(oa, "OPENAI_DEEP_BASE_URL", "https://api.example-llm.com/v1")
    for stage in ("triage", "deep"):
        prompt, scrubber = oa._prompt_for(stage, dict(EVENT))
        assert ADDRESS not in prompt and scrubber is not None


# ------------------------------------------------------------ the profiler asks a model too

from honeylens.analysis import attacker_profiler as ap  # noqa: E402


class _Reply:
    status = 200

    def __init__(self, payload: dict) -> None:
        self._payload = payload

    async def json(self) -> dict:
        return self._payload

    async def __aenter__(self) -> _Reply:
        return self

    async def __aexit__(self, *a: object) -> bool:
        return False


def _session(sent: list[dict]):
    class _Session:
        def __init__(self, *a: object, **k: object) -> None:
            pass

        def post(self, url: str, json: dict | None = None, headers: dict | None = None) -> _Reply:
            sent.append({"url": url, "json": json})
            body = __import__("json").dumps(json)
            seen = TOKEN.search(body)
            answer = {
                "intent": "RECON",
                "threat_level": "LOW",
                "summary": f"{seen.group() if seen else ADDRESS} scans widely.",
                "recommendations": f"Block {seen.group() if seen else ADDRESS}.",
            }
            content = __import__("json").dumps(answer)
            return _Reply({"choices": [{"message": {"content": content}}], "response": content})

        async def __aenter__(self) -> _Session:
            return self

        async def __aexit__(self, *a: object) -> bool:
            return False

    return _Session


PROFILE = {"attack_types": ["RCE"], "hostname": "203-0-113-7.dyn.example", "country": "ZZ"}


@pytest.mark.parametrize(
    "provider, base, leaves",
    [
        ("nous", "", True),
        ("openai", "https://api.example-llm.com/v1", True),
        ("openai", "http://10.20.30.40/v1", False),
    ],
)
def test_the_profiler_names_the_source_by_a_pseudonym_outside_the_network(
    provider: str, base: str, leaves: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    import asyncio

    sent: list[dict] = []
    monkeypatch.setitem(ap.ATTACKER_PROFILING, "ai_provider", provider)
    monkeypatch.setitem(ap.ATTACKER_PROFILING, "nous_api_key", "test-key")
    monkeypatch.setitem(ap.ATTACKER_PROFILING, "openai_api_key", "test-key")
    monkeypatch.setitem(ap.ATTACKER_PROFILING, "openai_base_url", base)
    monkeypatch.setitem(ap.ATTACKER_PROFILING, "openai_model", "m")
    monkeypatch.setattr(ap.aiohttp, "ClientSession", _session(sent))
    result = asyncio.run(ap.ai_analyze_profile(ADDRESS, dict(PROFILE)))
    body = __import__("json").dumps(sent[0]["json"])
    assert (ADDRESS not in body) is leaves
    assert ("203-0-113-7" not in body) is leaves  # the pointer name spells the address too
    assert ADDRESS in result["summary"] and ADDRESS in result["recommendations"]
    assert not TOKEN.search(result["summary"])
