"""Nine secret/config-file shapes the registry still missed, measured 2026-12-13 across the fleet.

Found while diagnosing the unlabelled external volume on `sensor-e`'s SharePoint decoy (16.1%) and
the NetScaler decoy (fleet review 2026-12-13 §8). The bare secret-file GETs below landed with no
verdict; baseline persona recon (`GET /`, favicon, robots, the decoy's own login page) is
deliberately left unlabelled — it is expected honeypot noise, not a threat signal. Re-measured on
all eight sensors over 7 days, external only (`source_class IS NULL`):

    shape                        rows   srcs   unlabelled
    appsettings(.env).json        ~450   ~90       ~343
    .ssh/id_{rsa,ed25519,...}     ~349   ~50       ~129
    database.yml                  ~210   ~56       ~193
    parameters.yml                ~173   ~44       ~148
    .gitlab-ci.yml                ~132   ~50       ~118
    .htpasswd                     ~127   ~35       ~113
    .npmrc                        ~126   ~55       ~108
    /app/etc/env.php (Magento)     ~56   ~22        ~54
    .anthropic/config.json         ~25   ~19        ~25

Verdict choice: all share `SENSITIVE_FILE`, as `aws_cli_credentials_file` / `config_secrets_json`
do, for the same reason — each is a credential (`.htpasswd` hashes, `.ssh/id_*` private keys,
`.npmrc` registry token, Magento `env.php` DB creds + crypt key, `appsettings.json` /
`parameters.yml` / `database.yml` connection strings, `.anthropic/config.json` an API key) or a
deployment-config disclosure (`.gitlab-ci.yml`, like `.circleci/config.yml`). These are bare GETs
from scanner ranges; none is an exploit and none earns a verdict that claims one.

Boundaries (each load-bearing):
 - `env.php` is matched ONLY under the Magento `/app/etc/` path — a bare `/env.php` is an
   info-disclosure endpoint, not this file, and stays out.
 - `parameters.yml` / `database.yml` carry a leading `/`, so `/hyperparameters.yaml` and
   `/metadatabase.yml` do not match.
 - `/openapi.yaml`, `/swagger.yml` are public API surface and stay unlabelled.
"""

from __future__ import annotations

from .test_credential_and_framework_gaps import by_path


class TestSecretFileSweep:
    def test_htpasswd(self) -> None:
        assert "SENSITIVE_FILE" in by_path("/.htpasswd")
        assert "SENSITIVE_FILE" in by_path("/admin/.htpasswd")

    def test_appsettings_json_plain_and_env_suffixed(self) -> None:
        for path in ("/appsettings.json", "/appsettings.Production.json"):
            assert "SENSITIVE_FILE" in by_path(path), path

    def test_npmrc(self) -> None:
        assert "SENSITIVE_FILE" in by_path("/.npmrc")

    def test_gitlab_ci_both_spellings(self) -> None:
        for path in ("/.gitlab-ci.yml", "/.gitlab-ci.yaml"):
            assert "SENSITIVE_FILE" in by_path(path), path

    def test_ssh_private_keys(self) -> None:
        for path in ("/.ssh/id_ed25519", "/.ssh/id_rsa", "/home/ubuntu/.ssh/id_ecdsa"):
            assert "SENSITIVE_FILE" in by_path(path), path

    def test_magento_env_php(self) -> None:
        assert "SENSITIVE_FILE" in by_path("/app/etc/env.php")

    def test_rails_database_yml(self) -> None:
        for path in ("/config/database.yml", "/database.yaml"):
            assert "SENSITIVE_FILE" in by_path(path), path

    def test_symfony_parameters_yml(self) -> None:
        for path in ("/app/config/parameters.yml", "/parameters.yaml"):
            assert "SENSITIVE_FILE" in by_path(path), path

    def test_anthropic_config_json(self) -> None:
        assert "SENSITIVE_FILE" in by_path("/.anthropic/config.json")

    # --- boundaries: these must NOT earn SENSITIVE_FILE -------------------------------------

    def test_bare_env_php_is_not_this_file(self) -> None:
        assert "SENSITIVE_FILE" not in by_path("/env.php")

    def test_hyperparameters_and_metadatabase_do_not_match(self) -> None:
        assert "SENSITIVE_FILE" not in by_path("/hyperparameters.yaml")
        assert "SENSITIVE_FILE" not in by_path("/metadatabase.yml")

    def test_public_api_surface_stays_unlabelled(self) -> None:
        assert "SENSITIVE_FILE" not in by_path("/openapi.yaml")
