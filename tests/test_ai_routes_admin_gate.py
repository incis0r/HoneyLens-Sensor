"""Security gate: two state-changing AI routes must require admin (public-release doc §8).

`DELETE /ai/rules/custom/{rule_id}` permanently deletes a custom rule and
`POST /ai/feedback/{event_id}` flips `ai_analysis.analyst_reviewed` plus the
`rule_statistics` TP/FP counters. Every sibling handler gates on
`request.state.is_admin`; these two did not, so a logged-in `user`-role account
could drive them. The handlers are plain functions, so they're called directly
with a fake Request (bypassing Depends), mirroring tests/test_admin_routes.py.
"""

from __future__ import annotations

import asyncio
from contextlib import contextmanager
from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from honeylens.routes.ai import feedback as feedback_mod
from honeylens.routes.ai import rules as rules_mod


def _req(*, is_admin: bool, body: dict | None = None):
    async def _json():
        return body or {}

    return SimpleNamespace(state=SimpleNamespace(is_admin=is_admin), json=_json)


def _run(r):
    return asyncio.run(r) if asyncio.iscoroutine(r) else r


@contextmanager
def _fake_cursor(fetchone=None):
    class _Cur:
        def execute(self, *a, **k):
            pass

        def fetchone(self):
            return fetchone

        def fetchall(self):
            return []

    yield _Cur()


# --- DELETE /ai/rules/custom/{rule_id} -------------------------------------------------


def test_delete_custom_rule_rejects_non_admin():
    with pytest.raises(HTTPException) as e:
        _run(rules_mod.ai_delete_custom_rule(1, _req(is_admin=False)))
    assert e.value.status_code == 403


def test_delete_custom_rule_allows_admin(monkeypatch):
    monkeypatch.setattr(rules_mod, "db_cursor", lambda: _fake_cursor(fetchone=("myrule",)))
    assert _run(rules_mod.ai_delete_custom_rule(1, _req(is_admin=True))) == {"deleted": "myrule"}


# --- POST /ai/feedback/{event_id} ------------------------------------------------------


def test_feedback_rejects_non_admin_before_touching_the_db():
    # A non-admin must be refused by the gate before any JSON parse or DB write.
    with pytest.raises(HTTPException) as e:
        _run(feedback_mod.ai_feedback("deadbeef", _req(is_admin=False, body={"feedback": "tp"})))
    assert e.value.status_code == 403
