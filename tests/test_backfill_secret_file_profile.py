"""The targeted additive backfill profile for the nine secret/config-file rules.

Added 2026-12-13 alongside the SENSITIVE_FILE rules in web_injection.py (config_htpasswd,
config_dotnet_appsettings, config_npmrc, config_gitlab_ci, ssh_private_key_file,
config_magento_env_php, config_rails_database_yaml, config_symfony_parameters_yaml,
config_anthropic_api_key). The rules only label new events, so this profile lets
`backfill_rule_profile` carry the verdict over the stored window WITHOUT an authoritative fleet
pass -- additive, idempotent, one day-slice at a time.

The slice predicate is a loose ILIKE SUPERSET and the nine rules decide what each candidate
actually is, exactly as every other profile does.
"""

from __future__ import annotations

import fnmatch

from honeylens.classification import text_rules as t
from honeylens.tools import backfill_rule_profile as b

_RULES = frozenset(
    {
        "config_htpasswd",
        "config_dotnet_appsettings",
        "config_npmrc",
        "config_gitlab_ci",
        "ssh_private_key_file",
        "config_magento_env_php",
        "config_rails_database_yaml",
        "config_symfony_parameters_yaml",
        "config_anthropic_api_key",
    }
)


def _names_by_type() -> dict[str, set[str]]:
    out: dict[str, set[str]] = {}
    for name, rule in [(n, a) for a, n, _p in t._RULES]:
        out.setdefault(name, set()).add(rule)
    return out


def test_profile_registered():
    assert "secret-file-sweep" in b.PROFILES
    assert b.PROFILES["secret-file-sweep"].rules == _RULES
    assert b.PROFILES["secret-file-sweep"].slice_sql is b._BY_PATH


def test_each_rule_exists_and_tags_sensitive_file():
    names = _names_by_type()
    for rule in _RULES:
        assert rule in names, rule
        assert names[rule] == {"SENSITIVE_FILE"}, rule


def test_slice_args_present_for_path_and_query():
    args = b._SLICE_ARGS.get("secret-file-sweep")
    assert isinstance(args, list) and len(args) == 2  # path ILIKE ANY + query ILIKE ANY


def test_shapes_find_real_sweep_paths_and_spare_benign():
    path_shapes = b._SLICE_ARGS["secret-file-sweep"][0]

    def ilike_any(s: str, pats: list[str]) -> bool:
        s = s.lower()
        return any(fnmatch.fnmatch(s, p.replace("%", "*").lower()) for p in pats)

    for real in (
        "/.htpasswd",
        "/appsettings.Production.json",
        "/.npmrc",
        "/.gitlab-ci.yml",
        "/home/ubuntu/.ssh/id_ed25519",
        "/app/etc/env.php",
        "/config/database.yml",
        "/app/config/parameters.yaml",
        "/.anthropic/config.json",
    ):
        assert ilike_any(real, path_shapes), real

    # Benign paths the superset must not drag in
    assert not ilike_any("/wp-login.php?redirect_to=/wp-admin/", path_shapes)
    assert not ilike_any("/api/v1/accounts?page=0", path_shapes)
    assert not ilike_any("/index.html", path_shapes)
