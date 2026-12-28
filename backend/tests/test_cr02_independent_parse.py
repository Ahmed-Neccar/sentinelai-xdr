"""CR-02 independent offline render/config contract; no engine, services or I/O to hosts.

Run with the existing Python unittest runner in an empty environment and without
.env files. Only read repository templates and parse synthetic strings.
"""
import base64
import runpy
import unittest
from pathlib import Path
from urllib.parse import parse_qsl, quote, unquote, urlsplit

from app.core.config import Settings
from pydantic import ValidationError


DUMMY = "CR02 fixture @:/+% ü"
ENCODED = quote(DUMMY, safe="")
QUERY = [
    ("host", "gateway"),
    ("host", "gateway2"),
    ("target_session_attrs", "read-write"),
    ("connect_timeout", "5"),
]
RUNTIME = f"postgresql+psycopg://sentinel_runtime:{ENCODED}@/sentinel"
MIGRATION = f"postgresql+psycopg://sentinel_migrator:{ENCODED}@/sentinel"
CANONICAL = "?host=gateway&host=gateway2&target_session_attrs=read-write&connect_timeout=5"
SINGLE = (
    f"postgresql+psycopg://fixture_role:{ENCODED}@db.example.invalid:5441/fixture"
    "?sslmode=verify-full"
)


def settings(url=SINGLE, component="api", **overrides):
    values = {
        "SENTINEL_ENV": "production",
        "SENTINEL_COMPONENT": component,
        "SECRET_KEY": "cr02-dummy-" * 5,
        "MFA_ENCRYPTION_KEY": base64.urlsafe_b64encode(b"C" * 32).decode(),
        "CLOUD_CONNECTOR_ENCRYPTION_KEY": base64.urlsafe_b64encode(b"D" * 32).decode(),
        "SENTINEL_JOB_RUNNER": "celery",
        "DATABASE_URL": url,
        "REDIS_URL": "rediss://cache.example.invalid:6380/0",
        "CORS_ORIGINS": "https://ui.example.invalid,https://[2001:db8::2]:8443",
    }
    return Settings(_env_file=None, **(values | overrides))


class TestCR02IndependentParse(unittest.TestCase):
    def test_render_exact_contract_and_components(self):
        root = Path(__file__).resolve().parents[2]
        services = runpy.run_path(str(root / "deploy" / "ha_stack.py"))["render"]()["services"]
        for name, role, component, placeholder, expected in (
            ("backend", "sentinel_runtime", "api", "POSTGRES_APP_PASSWORD", RUNTIME),
            ("worker", "sentinel_runtime", "worker", "POSTGRES_APP_PASSWORD", RUNTIME),
            ("celery-beat", "sentinel_runtime", "worker", "POSTGRES_APP_PASSWORD", RUNTIME),
            ("db-migrate", "sentinel_migrator", "migration",
             "POSTGRES_MIGRATOR_PASSWORD", MIGRATION),
        ):
            with self.subTest(service=name):
                env = services[name]["environment"]
                template = env["DATABASE_URL"]
                self.assertEqual(env["SENTINEL_COMPONENT"], component)
                self.assertEqual(template.count("${" + placeholder + ":?required}"), 1)
                url = template.replace("${" + placeholder + ":?required}", ENCODED)
                self.assertEqual(url, expected + CANONICAL)
                parts = urlsplit(url)
                self.assertEqual(parts.username, role)
                self.assertEqual(unquote(parts.password), DUMMY)
                self.assertIsNone(parts.hostname)
                self.assertEqual(parse_qsl(parts.query), QUERY)
                self.assertEqual(parts.path, "/sentinel")
                if component == "migration":
                    self.assertEqual(env["MIGRATION_DATABASE_URL"], template)
                    result = settings(url, component, MIGRATION_DATABASE_URL=url)
                    self.assertEqual(result.migration_database_url, url)
                else:
                    result = settings(url, component)
                self.assertEqual(result.database_url, url)

    def test_single_host_scheme_and_tls_preservation(self):
        for url in (
            SINGLE,
            SINGLE.replace("postgresql+psycopg", "postgresql", 1),
            SINGLE.replace("db.example.invalid:5441", "[2001:db8::4]:5441"),
        ):
            with self.subTest(url_kind=urlsplit(url).scheme):
                result = settings(url)
                self.assertEqual(result.database_url, url)
                self.assertEqual(parse_qsl(urlsplit(result.database_url).query),
                                 [("sslmode", "verify-full")])
                self.assertEqual(result.redis_url, "rediss://cache.example.invalid:6380/0")
                self.assertEqual(len(result.cors_origin_list), 2)

    def test_invalid_ha_forms_and_component_pair(self):
        # Ordinary configuration typos, absent values, and policy mismatches.
        examples = (
            (RUNTIME + CANONICAL.replace("&connect_timeout=5", ""), "api"),
            (RUNTIME + CANONICAL.replace("connect_timeout=5", "connect_timeout=0"), "api"),
            (RUNTIME + CANONICAL.replace("gateway&host=gateway2", "gateway2&host=gateway"), "api"),
            (RUNTIME + CANONICAL.replace("read-write", "read-only"), "worker"),
            (RUNTIME + CANONICAL + "&host=gateway3", "worker"),
            (RUNTIME + CANONICAL + "&sslmode=require", "api"),
            (RUNTIME.replace(ENCODED, "%20%09") + CANONICAL, "worker"),
            (RUNTIME.replace(ENCODED, "CHANGEME") + CANONICAL, "api"),
            (RUNTIME.replace(ENCODED, "%24%7BMISSING%7D") + CANONICAL, "api"),
            (RUNTIME.replace("/sentinel", "/fixture") + CANONICAL, "worker"),
            (MIGRATION + CANONICAL, "worker"),
            (RUNTIME + CANONICAL, "migration"),
        )
        for index, (url, component) in enumerate(examples):
            with self.subTest(case=index), self.assertRaises(ValidationError) as caught:
                settings(url, component, MIGRATION_DATABASE_URL=MIGRATION + CANONICAL)
            self.assertIn("DATABASE_URL", str(caught.exception))
            self.assertNotIn(ENCODED, str(caught.exception))

    def test_single_host_and_tls_policy_negative_regression(self):
        samples = (
            ("DATABASE_URL", SINGLE.replace("5441", "65536")),
            ("DATABASE_URL", SINGLE.replace("db.example.invalid:5441", "db.example.invalid:abc")),
            ("DATABASE_URL", SINGLE.replace("fixture_role", "SENTINEL")),
            ("DATABASE_URL", SINGLE.replace(ENCODED, "%50OSTGRES")),
            ("DATABASE_URL", SINGLE.replace(ENCODED, "%09")),
            ("DATABASE_URL", SINGLE.replace("/fixture?", "/?")),
            ("CORS_ORIGINS", "http://ui.example.invalid"),
            ("CORS_ORIGINS", "https://ui.example.invalid/"),
            ("REDIS_URL", "https://cache.example.invalid:6380/0"),
        )
        for index, (field, value) in enumerate(samples):
            with self.subTest(case=index), self.assertRaises(ValidationError) as caught:
                settings(**{field: value})
            expected = "bootstrap role" if "SENTINEL:" in value else field
            self.assertIn(expected, str(caught.exception))
            self.assertNotIn(ENCODED, str(caught.exception))

    def test_migration_requires_both_private_urls(self):
        for migration_url in (
            None,
            MIGRATION.replace(ENCODED, "sentinel_migrator_dev_only") + CANONICAL,
            RUNTIME + CANONICAL,
        ):
            with self.subTest(case=migration_url is None), self.assertRaisesRegex(
                ValidationError, "MIGRATION_DATABASE_URL"
            ):
                settings(MIGRATION + CANONICAL, "migration", MIGRATION_DATABASE_URL=migration_url)

    def test_single_host_migration_legacy_contract(self):
        migration = SINGLE.replace("fixture_role", "fixture_schema_owner")
        result = settings(migration, "migration", MIGRATION_DATABASE_URL=migration)
        self.assertEqual(result.database_url, migration)
        self.assertEqual(result.migration_database_url, migration)
