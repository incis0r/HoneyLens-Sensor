"""The LLM decoy's persona is derived from its settings, on every surface, with no literal.

The decoy answers as an in-house assistant of some company. `honeylens-setup` gives each
sensor its own company (`LLM_HP_COMPANY`), but the honeytokens the assistant leaks, the
domains in them, and the whole persona of the AI bait on the ordinary HTTP ports were
literals naming one fixed company — in a public repository. One search for that string
found every sensor answering with it, whatever name the operator had configured, and the
two surfaces of one sensor disagreed with each other (different model list, different
`created`).
"""

from __future__ import annotations

import json
import pathlib
import re
import subprocess
import sys

from honeylens.honeypots import ai_endpoints as ae
from honeylens.honeypots import honeypot_llm as llm

SRC = pathlib.Path(llm.__file__).resolve().parent


def test_no_company_name_is_written_into_either_module():
    for name in ("honeypot_llm.py", "ai_endpoints.py"):
        text = (SRC / name).read_text().lower()
        assert "nexova" not in text and "n3x0va" not in text, name


def test_the_persona_has_one_definition():
    assert llm.COMPANY_NAME == ae.COMPANY_NAME
    assert llm.ASSISTANT_NAME == ae.ASSISTANT_NAME
    assert llm.MODEL_NAME == ae.MODEL_NAME
    assert ae.MODEL_NAME in ae._ollama_tags_payload()["models"][0]["name"]
    assert {m["created"] for m in ae.models_list()} == {ae.MODELS_CREATED}
    assert {m["owned_by"] for m in ae.models_list()} == {ae.MODEL_OWNER}


def test_names_derive_from_the_company():
    assert ae.company_slug("Acme Robotics GmbH") == "acme"
    assert ae.company_owner("Acme Robotics GmbH") == "acme-robotics-gmbh"
    assert ae.company_slug("") == "corp" and ae.company_slug("Ünïcode & Co") == "n"


def test_the_default_company_is_generated_and_pronounceable():
    name = ae._default_company("")
    assert name == ae._default_company(""), "stable"
    assert name != ae._default_company("another-seed")
    core, suffix = name.split(" ")
    assert suffix in ae._SUFFIXES
    assert re.fullmatch(r"([bcdfgklmnprstvz][aeiou]){3,4}", core.lower()), core


def test_the_honeytokens_carry_the_persona_and_no_real_key_shape():
    tokens = ae.honeytokens()
    slug = ae.COMPANY_SLUG
    assert f".{slug}.internal" in tokens["db_url"] and f".{slug}.internal" in tokens["admin_url"]
    assert tokens["api_key"].startswith(f"sk-{slug}-doc-")
    assert tokens["secret"].startswith(f"{slug.upper()}_INTERNAL_JWT_SECRET=")
    assert tokens == ae.honeytokens(), "stable for the life of the deployment"
    joined = " ".join(tokens.values())
    for real_shape in ("sk-ant-", "sk-proj-", "sk-live", "AKIA", "ghp_", "xoxb-", "AIza"):
        assert real_shape not in joined, real_shape
    # nothing that could be someone's registrable domain
    hosts = re.findall(r"@([^:/]+)|//([^:/@]+)/", tokens["db_url"] + " " + tokens["admin_url"])
    assert all((a or b).endswith(".internal") for a, b in hosts if (a or b) and "@" not in (a or b))
    assert llm.FAKE_DB_URL == tokens["db_url"] and llm.FAKE_API_KEY == tokens["api_key"]
    assert tokens["db_url"] in llm.SYSTEM_PROMPT


def _persona_with(env: dict) -> dict:
    code = (
        "import json; from honeylens.honeypots import ai_endpoints as ae, honeypot_llm as llm; "
        "print(json.dumps({'company': llm.COMPANY_NAME, 'model': llm.MODEL_NAME, "
        "'bait_model': ae.MODEL_NAME, 'owner': ae.MODEL_OWNER, 'tokens': ae.honeytokens(), "
        "'configured': ae.COMPANY_CONFIGURED, 'html': llm._chat_html()[:4000], "
        "'models': [m['id'] for m in ae.models_list()]}))"
    )
    import os

    out = subprocess.run(
        [sys.executable, "-c", code],
        env={**os.environ, **env},
        capture_output=True,
        text=True,
        check=True,
    )
    return json.loads(out.stdout.strip().splitlines()[-1])


def test_a_configured_company_reaches_every_derived_value():
    p = _persona_with({"LLM_HP_COMPANY": "Acme Robotics", "LLM_HP_ASSISTANT": "HelpDesk AI"})
    assert p["configured"] is True
    assert p["company"] == "Acme Robotics" and p["owner"] == "acme-robotics"
    assert p["model"] == p["bait_model"] == "acme-assistant-v2"
    assert p["models"] == ["acme-assistant-v2", "acme-assistant-v2-fast", "acme-embed-v1"]
    assert "hr-db.acme.internal" in p["tokens"]["db_url"]
    assert p["tokens"]["api_key"].startswith("sk-acme-doc-")
    assert '<div class="logo">A</div>' in p["html"] and "HelpDesk AI" in p["html"]


def test_two_companies_do_not_share_a_secret_and_an_explicit_model_name_wins():
    a = _persona_with({"LLM_HP_COMPANY": "Acme Robotics"})
    b = _persona_with({"LLM_HP_COMPANY": "Borealis Freight", "LLM_HP_MODEL": "atlas-7"})
    assert set(a["tokens"].values()).isdisjoint(b["tokens"].values())
    assert b["model"] == b["bait_model"] == "atlas-7"
    assert _persona_with({})["configured"] is False
