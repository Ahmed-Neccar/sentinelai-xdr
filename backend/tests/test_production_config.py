import pytest
from app.core.config import Settings
from pydantic import ValidationError

BASE_PRODUCTION_SETTINGS = {
    "SENTINEL_ENV": "production",
    "SENTINEL_LICENSE_PUBLIC_KEY": "Y2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2M=",
    "SECRET_KEY": "a" * 48,
    "MFA_ENCRYPTION_KEY": "YWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWE=",
    "CLOUD_CONNECTOR_ENCRYPTION_KEY": "YmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmI=",
    "SENTINEL_BOOTSTRAP_ADMIN_PASSWORD": "",
    "DATABASE_URL": "postgresql+psycopg://sentinel_runtime:strong-app-password@db:5432/sentinel",
    "REDIS_URL": "redis://redis:6379/0",
    "SENTINEL_JOB_RUNNER": "celery",
    "CORS_ORIGINS": "https://xdr.example.com",
}


def production_settings(**overrides: str) -> Settings:
    return Settings(_env_file=None, **(BASE_PRODUCTION_SETTINGS | overrides))


def test_production_configuration_accepts_secure_baseline() -> None:
    settings = production_settings()
    assert settings.sentinel_env == "production"


@pytest.mark.parametrize(
    ("key", "value", "message"),
    [
        ("SECRET_KEY", "dev-insecure-change-me", "SECRET_KEY"),
        ("SECRET_KEY", "replace-with-a-long-random-string", "SECRET_KEY"),
        ("MFA_ENCRYPTION_KEY", None, "MFA_ENCRYPTION_KEY"),
        ("MFA_ENCRYPTION_KEY", "not-a-valid-key", "MFA_ENCRYPTION_KEY"),
        ("CLOUD_CONNECTOR_ENCRYPTION_KEY", None, "CLOUD_CONNECTOR_ENCRYPTION_KEY"),
        (
            "CLOUD_CONNECTOR_ENCRYPTION_KEY",
            "not-a-valid-key",
            "CLOUD_CONNECTOR_ENCRYPTION_KEY",
        ),
        (
            "DATABASE_URL",
            "postgresql+psycopg://sentinel_runtime:sentinel_runtime_dev_only@db:5432/sentinel",
            "DATABASE_URL",
        ),
        ("REDIS_URL", None, "REDIS_URL"),
        ("SENTINEL_JOB_RUNNER", "thread", "SENTINEL_JOB_RUNNER"),
        ("CORS_ORIGINS", "http://xdr.example.com", "CORS_ORIGINS"),
    ],
)
def test_production_configuration_rejects_unsafe_defaults(
    key: str, value: str | None, message: str
) -> None:
    with pytest.raises(ValidationError, match=message):
        production_settings(**{key: value})


def test_unknown_environment_is_rejected() -> None:
    with pytest.raises(ValidationError, match="SENTINEL_ENV"):
        Settings(_env_file=None, SENTINEL_ENV="staging")


def test_connector_and_mfa_encryption_keys_must_be_distinct() -> None:
    with pytest.raises(ValidationError, match="must be different"):
        production_settings(
            CLOUD_CONNECTOR_ENCRYPTION_KEY=BASE_PRODUCTION_SETTINGS["MFA_ENCRYPTION_KEY"]
        )


@pytest.mark.parametrize(
    ("migration_url", "message"),
    [
        (None, "MIGRATION_DATABASE_URL"),
        (
            "postgresql+psycopg://sentinel_migrator:sentinel_migrator_dev_only@db:5432/sentinel",
            "private migration password",
        ),
        (
            "postgresql+psycopg://sentinel:strong-password@db:5432/sentinel",
            "bootstrap role",
        ),
    ],
)
def test_migration_component_requires_private_schema_owner_role(
    migration_url: str | None, message: str
) -> None:
    with pytest.raises(ValidationError, match=message):
        production_settings(
            SENTINEL_COMPONENT="migration",
            MIGRATION_DATABASE_URL=migration_url,
        )


def test_optional_settings_left_empty_by_compose_count_as_not_configured() -> None:
    # Compose passes ${METRICS_TOKEN:-} and the OIDC variables as empty strings.
    settings = production_settings(
        METRICS_TOKEN="",
        OIDC_ISSUER="",
        OIDC_CLIENT_ID="",
        OIDC_CLIENT_SECRET=" ",  # noqa: S106 - a blank value under test, not a secret
        OIDC_REDIRECT_URI="",
    )
    assert settings.metrics_token is None and settings.oidc_issuer is None
    # A token that is set must still be long enough, and empty required keys still fail.
    with pytest.raises(ValidationError, match="METRICS_TOKEN"):
        production_settings(METRICS_TOKEN="short")  # noqa: S106 - test value
    with pytest.raises(ValidationError, match="MFA_ENCRYPTION_KEY"):
        production_settings(MFA_ENCRYPTION_KEY="")
    with pytest.raises(ValidationError, match="CLOUD_CONNECTOR_ENCRYPTION_KEY"):
        production_settings(CLOUD_CONNECTOR_ENCRYPTION_KEY="")


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("REDIS_URL", ""),
        ("REDIS_URL", "not-a-service-url"),
        ("REDIS_URL", "redis:///0"),
        ("REDIS_URL", "redis://redis:invalid/0"),
        ("DATABASE_URL", "postgresql+psycopg://runtime@db:5432/sentinel"),
        ("DATABASE_URL", "postgresql+psycopg://runtime:@db:5432/sentinel"),
        (
            "DATABASE_URL",
            "postgresql+psycopg://runtime:replace-with-a-long-random-string@db:5432/sentinel",
        ),
        ("DATABASE_URL", "postgresql+psycopg://runtime:%70assword@db:5432/sentinel"),
        ("DATABASE_URL", "sqlite:///fixture.db"),
        ("DATABASE_URL", "postgresql+psycopg://:fixture-secret@db:5432/sentinel"),
        ("DATABASE_URL", "postgresql+psycopg://runtime:fixture-secret@db:5432"),
        ("CORS_ORIGINS", "https://xdr.example.invalid/path"),
        ("CORS_ORIGINS", "https://synthetic:fixture@xdr.example.invalid"),
        ("CORS_ORIGINS", "https://xdr.example.invalid?query=fixture"),
        ("CORS_ORIGINS", "https://xdr.example.invalid#fixture"),
        ("CORS_ORIGINS", "https://xdr.example.invalid:invalid"),
    ],
)
def test_production_rejects_malformed_service_urls_and_non_origin_cors(key: str, value: str):
    with pytest.raises(ValidationError, match=key):
        production_settings(**{key: value})


def test_startup_validation_text_does_not_display_configuration_inputs():
    with pytest.raises(ValidationError) as error:
        Settings(
            _env_file=None,
            SENTINEL_ENV="production",
            SECRET_KEY="SYNTHETIC-MARKER-DO-NOT-LOG",  # noqa: S106
        )
    assert "SECRET_KEY must be at least 32 characters" in str(error.value)
    assert "input_value=" not in str(error.value)
    assert "DO-NOT-LOG" not in str(error.value)


def test_production_valid_service_urls_allow_tls_and_encoded_private_password():
    settings = production_settings(
        DATABASE_URL="postgresql+psycopg://sentinel_runtime:fixture%40secret@db:5432/sentinel",
        REDIS_URL="rediss://redis.example.invalid:6380/0",
        CORS_ORIGINS="https://xdr.example.invalid,https://[2001:db8::1]:8443",
    )
    assert len(settings.cors_origin_list) == 2


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("SECRET_KEY", " " * 48),
        ("SECRET_KEY", "\t" * 48),
        ("SECRET_KEY", " " * 32 + "short"),
        ("SECRET_KEY", "  replace-with-a-long-random-string  "),
        ("SENTINEL_BOOTSTRAP_ADMIN_PASSWORD", " " * 16),
        ("SENTINEL_BOOTSTRAP_ADMIN_PASSWORD", "\t" * 16),
        ("SENTINEL_BOOTSTRAP_ADMIN_PASSWORD", " " * 12 + "short"),
        ("SENTINEL_BOOTSTRAP_ADMIN_PASSWORD", "  replace-with-a-separate-long-random-password  "),
    ],
)
def test_production_rejects_whitespace_only_or_padded_placeholder_secrets(key, value):
    with pytest.raises(ValidationError, match="SECRET_KEY|Bootstrap admin password"):
        production_settings(**{key: value})


def test_production_keeps_private_values_unchanged():
    secret = " " + "synthetic-private-configuration-value" + " "
    password = " " + "synthetic-private-password" + " "
    settings = production_settings(SECRET_KEY=secret, SENTINEL_BOOTSTRAP_ADMIN_PASSWORD=password)
    assert settings.secret_key == secret
    assert settings.bootstrap_admin_password == password


@pytest.mark.parametrize("component", ["api", "worker"])
@pytest.mark.parametrize("key", [None, "", "  ", "not-valid-base64", "aW52YWxpZA=="])
def test_production_runtime_requires_valid_license_verifier(component, key):
    with pytest.raises(ValidationError, match="SENTINEL_LICENSE_PUBLIC_KEY"):
        production_settings(SENTINEL_COMPONENT=component, SENTINEL_LICENSE_PUBLIC_KEY=key)


def test_production_migration_does_not_require_runtime_license_verifier():
    settings = production_settings(
        SENTINEL_COMPONENT="migration",
        MIGRATION_DATABASE_URL="postgresql+psycopg://sentinel_migrator:fixture-secret@db/sentinel",
        SENTINEL_LICENSE_PUBLIC_KEY=None,
    )
    assert settings.service_component == "migration"