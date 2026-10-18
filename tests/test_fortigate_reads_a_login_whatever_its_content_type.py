"""A login form is read from the body, not from what the sender called it.

Measured on one sensor (internal capture review of 2026-11-22): 838 of 2,518 login attempts
had an empty username and credential, because the handlers asked aiohttp for form fields and
aiohttp parses a form only when ``Content-Type`` says form. Three senders posted ordinary
``username=…&credential=…`` bodies as ``text/plain`` or ``application/octet-stream``; the
first six days of a targeted campaign were invisible in the fields every report reads.
"""

from __future__ import annotations

import asyncio
import json

import pytest
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer

from honeylens.honeypots import honeypot_fortigate as fg

_SSLVPN = b"ajax=1&username=decoy-user&realm=&credential=decoy-pass%21"
_ADMIN = b"ajax=1&username=decoy-admin&secretkey=decoy-pass%21&redir=%2F"


@pytest.fixture
def decoy(tmp_path):
    log = tmp_path / "fortigate.json"

    async def run(method, path, **kw):
        honeypot = fg.FortiGateHoneypot(log_file=str(log))
        app = web.Application(middlewares=[fg._body_middleware_factory()])
        honeypot.setup_routes(app)
        async with TestClient(TestServer(app)) as client:
            await client.request(method, path, **kw)
        return [json.loads(line) for line in log.read_text().splitlines() if line.strip()]

    return run


def _login(decoy, path, body, content_type, event_type):
    headers = {"Content-Type": content_type} if content_type else {}
    events = asyncio.run(decoy("POST", path, data=body, headers=headers))
    (event,) = [e for e in events if e.get("event_type") == event_type]
    return event["data"]


@pytest.mark.parametrize(
    "content_type",
    [
        "application/x-www-form-urlencoded",
        "text/plain; charset=utf-8",
        "text/plain",
        "application/octet-stream",
    ],
)
def test_the_sslvpn_login_is_read_whatever_the_content_type(decoy, content_type):
    data = _login(decoy, "/remote/logincheck", _SSLVPN, content_type, "SSLVPN_LOGIN_ATTEMPT")

    assert data["username"] == "decoy-user"
    assert data["credential"] == "decoy-pass!"


@pytest.mark.parametrize(
    "content_type",
    ["application/x-www-form-urlencoded", "text/plain", "application/octet-stream"],
)
def test_the_admin_login_is_read_whatever_the_content_type(decoy, content_type):
    data = _login(decoy, "/logincheck", _ADMIN, content_type, "CREDENTIAL_CAPTURE")

    assert data["username"] == "decoy-admin"
    assert data["password"] == "decoy-pass!"
    assert data["redirect"] == "/"


def test_a_body_that_is_not_a_form_leaves_the_fields_empty(decoy):
    data = _login(
        decoy, "/remote/logincheck", b"\x00\x01\xff\xfe", "text/plain", "SSLVPN_LOGIN_ATTEMPT"
    )

    assert data["username"] == "" and data["credential"] == ""
