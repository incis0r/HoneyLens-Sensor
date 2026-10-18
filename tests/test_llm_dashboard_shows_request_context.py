"""The LLM dashboard says when a request carried more than the message it lists.

The table behind it stores the message that was answered. A caller's system prompt and tool
definitions are in the event's metadata; a compute thief sends a long system prompt and a
user message of `continue`, and the list showed `continue` with nothing to say there was more.
"""

from honeylens.routes.ics import _count
from honeylens.webui.dashboard_llm import llm_dashboard_html


def _event(**extra):
    base = {
        "timestamp": "2026-12-05T10:00:00",
        "attack_category": "BENIGN",
        "severity": "INFO",
        "actor_type": "LLM_AGENT",
        "src_ip": "203.0.113.9",
        "user_message": "continue",
        "attack_rules": [],
        "confidence": 10,
        "response_strategy": "templated",
        "session_id": "s",
    }
    return {**base, **extra}


def _page(event):
    return llm_dashboard_html(
        {
            "stats": {},
            "events": [event],
            "sessions": [],
            "by_category": [],
            "by_actor": [],
            "honeytokens": [],
        }
    )


def test_a_system_prompt_and_tools_are_announced_next_to_the_message():
    html = _page(_event(system_prompt_chars=4200, tools_count=3))
    assert "SYSTEM 4200" in html and "TOOLS 3" in html


def test_a_request_with_neither_shows_no_badge():
    html = _page(_event())
    assert "SYSTEM " not in html and "TOOLS " not in html


def test_counts_from_metadata_are_numbers_or_zero():
    assert _count("4200") == 4200
    assert _count(None) == 0 and _count("x") == 0 and _count("-3") == 0
