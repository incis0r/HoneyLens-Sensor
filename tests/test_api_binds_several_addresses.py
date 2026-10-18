"""``API_HOST`` may name several addresses, comma-separated (honeylens-setup writes the
addresses of the chosen management interfaces). One value behaves exactly as before: it goes
to ``uvicorn.run`` untouched. Several are bound here, one socket each, and served by ONE
``uvicorn.Server`` -- one process, one application, with or without TLS."""

from __future__ import annotations

import socket
import ssl
import subprocess
import threading
import time
from pathlib import Path
from typing import Any

import pytest

from honeylens import config


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("0.0.0.0", ("0.0.0.0",)),
        ("localhost", ("localhost",)),  # a single value is passed on as it is, as before
        ("::", ("::",)),
        ("192.0.2.10,198.51.100.7", ("192.0.2.10", "198.51.100.7")),
        (" 192.0.2.10 , 2001:db8::1 ", ("192.0.2.10", "2001:db8::1")),
        ("[2001:db8::1],192.0.2.10", ("2001:db8::1", "192.0.2.10")),
        ("2001:db8::1,fd00::5", ("2001:db8::1", "fd00::5")),
    ],
)
def test_api_host_is_one_value_or_a_comma_separated_list(value: str, expected: tuple) -> None:
    assert config.api_bind_addresses(value) == expected


@pytest.mark.parametrize(
    "value",
    ["192.0.2.10,", ",192.0.2.10", "192.0.2.10,,198.51.100.7", "192.0.2.10,host.example",
     "192.0.2.10,192.0.2.10", "192.0.2.10,[2001:db8::1", "192.0.2.10,fe80::1%eth0"],
)  # fmt: skip
def test_a_list_holds_ip_literals_only_each_once(value: str) -> None:
    with pytest.raises(ValueError, match="API_HOST"):
        config.api_bind_addresses(value)


def test_the_default_is_unchanged() -> None:
    assert config.api_bind_addresses(config.API_HOST) == (config.get_api_bind_address(),)


def _calls(monkeypatch: pytest.MonkeyPatch, host: str) -> dict[str, Any]:
    from honeylens import api

    seen: dict[str, Any] = {}
    monkeypatch.setattr(api, "get_api_bind_address", lambda: host)
    monkeypatch.setattr(api, "_ensure_certs", lambda: None)
    monkeypatch.setattr(api.uvicorn, "run", lambda app, **kw: seen.setdefault("run", kw))
    monkeypatch.setattr(api, "_serve_sockets", lambda hosts, port, **kw: seen.setdefault(
        "sockets", (hosts, port, kw)))  # fmt: skip
    return seen


@pytest.mark.parametrize("argv", [[], ["--no-tls"]])
def test_one_address_goes_to_uvicorn_run_exactly_as_before(
    monkeypatch: pytest.MonkeyPatch, argv: list[str]
) -> None:
    from honeylens import api

    seen = _calls(monkeypatch, "0.0.0.0")
    assert api.main(argv) == 0
    assert "sockets" not in seen
    kw = seen["run"]
    assert kw["host"] == "0.0.0.0"
    if argv:
        assert kw == {"host": "0.0.0.0", "port": api.API_PORT}
    else:
        assert kw == {
            "host": "0.0.0.0",
            "port": api.API_TLS_PORT,
            "ssl_certfile": str(api.TLS_CERT_FILE),
            "ssl_keyfile": str(api.TLS_KEY_FILE),
        }


@pytest.mark.parametrize("argv", [[], ["--no-tls"]])
def test_several_addresses_are_served_by_one_server(
    monkeypatch: pytest.MonkeyPatch, argv: list[str]
) -> None:
    from honeylens import api

    seen = _calls(monkeypatch, "192.0.2.10,2001:db8::1")
    assert api.main(argv) == 0
    assert "run" not in seen
    hosts, port, kw = seen["sockets"]
    assert hosts == ("192.0.2.10", "2001:db8::1")
    if argv:
        assert (port, kw) == (api.API_PORT, {})
    else:
        assert port == api.API_TLS_PORT
        assert kw == {"ssl_certfile": str(api.TLS_CERT_FILE), "ssl_keyfile": str(api.TLS_KEY_FILE)}


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _has_ipv6_loopback() -> bool:
    try:
        with socket.socket(socket.AF_INET6) as s:
            s.bind(("::1", 0))
        return True
    except OSError:
        return False


def _get(address: str, port: int, *, tls: bool) -> bytes:
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    deadline = time.monotonic() + 10
    while True:
        try:
            raw = socket.socket(family)
            raw.settimeout(3)
            raw.connect((address, port))
            break
        except OSError:
            raw.close()
            if time.monotonic() > deadline:
                raise
            time.sleep(0.05)
    conn: socket.socket = raw
    if tls:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        conn = ctx.wrap_socket(raw)
    with conn:
        conn.sendall(b"GET /x HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n")
        data = b""
        while chunk := conn.recv(4096):
            data += chunk
    return data


async def _app(scope: dict, receive: Any, send: Any) -> None:
    if scope["type"] == "lifespan":
        while True:
            msg = await receive()
            if msg["type"] == "lifespan.startup":
                await send({"type": "lifespan.startup.complete"})
            elif msg["type"] == "lifespan.shutdown":
                await send({"type": "lifespan.shutdown.complete"})
                return
    await send({"type": "http.response.start", "status": 200, "headers": []})
    await send({"type": "http.response.body", "body": b"ok"})


def _cert(tmp_path: Path) -> dict[str, str]:
    crt, key = tmp_path / "c.pem", tmp_path / "k.pem"
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
         "-subj", "/CN=t", "-keyout", str(key), "-out", str(crt)],
        check=True, capture_output=True,
    )  # fmt: skip
    return {"ssl_certfile": str(crt), "ssl_keyfile": str(key)}


@pytest.mark.parametrize("tls", [False, True])
def test_one_server_answers_on_every_address_and_nowhere_else(tmp_path: Path, tls: bool) -> None:
    from honeylens import api

    hosts = ["127.0.0.1"] + (["::1"] if _has_ipv6_loopback() else [])
    other = "127.0.0.2"  # loopback too, but not chosen
    port = _free_port()
    server: list[Any] = []
    kw = _cert(tmp_path) if tls else {}
    t = threading.Thread(
        target=api._serve_sockets,
        args=(tuple(hosts), port),
        kwargs={**kw, "app": _app, "started": server.append},
        daemon=True,
    )
    t.start()
    try:
        for host in hosts:
            reply = _get(host, port, tls=tls)
            assert reply.startswith(b"HTTP/1.1 200 ") and b"\r\nok\r\n" in reply
        with socket.socket() as s:
            s.settimeout(1)
            assert s.connect_ex((other, port)) != 0
    finally:
        deadline = time.monotonic() + 5
        while not server and time.monotonic() < deadline:
            time.sleep(0.05)
        server[0].should_exit = True
        t.join(10)
    assert not t.is_alive()


def test_an_address_that_cannot_be_bound_fails_before_serving() -> None:
    from honeylens import api

    with pytest.raises(OSError):
        api._serve_sockets(("127.0.0.1", "192.0.2.123"), _free_port(), app=_app)
