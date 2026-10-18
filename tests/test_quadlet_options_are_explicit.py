"""``quadlet()`` must not depend on the process environment when it is given options.

The configurator renders units from a profile it has just built, not from whatever
environment it happens to run in. With ``options=None`` the old behaviour (read the
environment) is unchanged: the golden files in ``tests/golden_quadlets`` were captured from
the function before ``QuadletOptions`` existed.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from honeylens.honeypots import cli, manifest

GOLDEN = Path(__file__).parent / "golden_quadlets"
KW = {
    "state_dir": "/var/lib/sensor",
    "image_tag": "main-abc",
    "registry": "registry.example/honeylens",
}
ENV_VARS = (
    "SENSOR_HOSTNAME",
    "WAF_CANARY_ENABLED",
    "WAF_CANARY_SALT",
    "WAF_CANARY_VENDOR",
    "H2_CAPTURE_ENABLED",
)


def _scrub(monkeypatch: pytest.MonkeyPatch) -> None:
    for var in ENV_VARS:
        monkeypatch.delenv(var, raising=False)


def _set_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SENSOR_HOSTNAME", "edge-7")
    monkeypatch.setenv("WAF_CANARY_ENABLED", "true")
    monkeypatch.setenv("WAF_CANARY_SALT", "salt-123")
    monkeypatch.setenv("WAF_CANARY_VENDOR", "Acme-Shield")
    monkeypatch.setenv("H2_CAPTURE_ENABLED", "1")


@pytest.mark.parametrize("name", ["http", "netscaler", "ssh"])
def test_options_none_is_byte_identical_to_the_pre_options_output(monkeypatch, name):
    _set_env(monkeypatch)
    expected = (GOLDEN / f"{name}.container").read_text()
    assert cli.quadlet(manifest.get(name), **KW) == expected
    assert cli.quadlet(manifest.get(name), **KW, options=None) == expected


def test_explicit_options_ignore_the_environment(monkeypatch):
    _scrub(monkeypatch)
    options = cli.QuadletOptions(
        sensor_hostname="edge-7",
        waf_canary=True,
        waf_salt="salt-123",
        waf_vendor="Acme-Shield",
        h2_capture=True,
    )
    for name in ("http", "netscaler", "ssh"):
        assert (
            cli.quadlet(manifest.get(name), **KW, options=options)
            == (GOLDEN / f"{name}.container").read_text()
        )


def test_explicit_options_off_beat_an_environment_that_turns_things_on(monkeypatch):
    _set_env(monkeypatch)
    options = cli.QuadletOptions(
        sensor_hostname="other", waf_canary=False, waf_salt="", waf_vendor="", h2_capture=False
    )
    text = cli.quadlet(manifest.get("netscaler"), **KW, options=options)
    assert "Environment=SENSOR_HOSTNAME=other" in text
    assert "WAF_CANARY" not in text
    assert "salt-123" not in text and "Acme-Shield" not in text
    assert "HONEYLENS_H2_CAPTURE" not in cli.quadlet(manifest.get("http"), **KW, options=options)


def test_missing_hostname_falls_back_to_the_real_one(monkeypatch):
    _scrub(monkeypatch)
    monkeypatch.setattr(cli.socket, "gethostname", lambda: "real-host")
    assert cli.QuadletOptions.from_environment().sensor_hostname is None
    assert "SENSOR_HOSTNAME=real-host" in cli.quadlet(manifest.get("netscaler"), **KW)
    options = cli.QuadletOptions(
        sensor_hostname=None, waf_canary=False, waf_salt="", waf_vendor="", h2_capture=False
    )
    assert "SENSOR_HOSTNAME=real-host" in cli.quadlet(
        manifest.get("netscaler"), **KW, options=options
    )


def test_from_environment_reads_exactly_the_five_variables(monkeypatch):
    _set_env(monkeypatch)
    monkeypatch.setenv("WAF_CANARY_SALT", "  padded  ")
    assert cli.QuadletOptions.from_environment() == cli.QuadletOptions(
        sensor_hostname="edge-7",
        waf_canary=True,
        waf_salt="padded",
        waf_vendor="Acme-Shield",
        h2_capture=True,
    )
