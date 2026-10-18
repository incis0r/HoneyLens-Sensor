"""A setting that no code reads is removed, not kept.

Three keys were defined and read nowhere: an operator could set them and believe something
had changed. A setting comes back together with the code that reads it.
"""

from __future__ import annotations

from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
GONE = ["enrich_ai_prompts", "ATTACK_KB_ENRICH_PROMPTS", "auto_enrich_on_ai", "kev_escalate"]


@pytest.mark.parametrize("name", GONE)
def test_the_unread_setting_is_gone(name: str) -> None:
    for path in (ROOT / "src" / "honeylens" / "config.py", ROOT / ".env.example"):
        assert name not in path.read_text(), f"{name} in {path.name}"


@pytest.mark.parametrize("name", GONE)
def test_nothing_else_mentions_it(name: str) -> None:
    hits = [
        str(p.relative_to(ROOT))
        for p in (ROOT / "src").rglob("*.py")
        if name in p.read_text(errors="ignore")
    ]
    assert hits == []
