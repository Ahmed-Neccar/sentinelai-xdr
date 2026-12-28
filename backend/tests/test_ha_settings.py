"""Offline render-to-Settings checks. No database client or network needed."""

import base64
import runpy
import unittest
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from pydantic import ValidationError

from app.core.config import Settings


def production(url, component="api", **kwargs):
    return Settings(
        _env_file=None,
        SENTINEL_ENV="production",
        SENTINEL_COMPONENT=component,
        SECRET_KEY="x" * 40,
        MFA_ENCRYPTION_KEY=base64.urlsafe_b64encode(b"a" * 32).decode(),
        CLOUD_CONNECTOR_ENCRYPTION_KEY=base64.urlsafe_b64encode(b"b" * 32).decode(),
        SENTINEL_JOB_RUNNER="celery",
        CORS_ORIGINS="https://ui.invalid",
        REDIS_URL="rediss://cache.invalid",
        DATABASE_URL=url,
        **kwargs,
    )


class TestHASettings(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        script = Path(__file__).resolve().parents[2] / "deploy" / "ha_stack.py"
        cls.services = runpy.run_path(str(script))["render"]()["services"]
        cls.template = cls.services["backend"]["environment"]["DATABASE_URL"]
        cls.url = cls.template.replace("${POSTGRES_APP_PASSWORD:?required}", "unit%40sample")

    def test_runtime(self):
        for name in ("backend", "worker", "celery-beat"):
            with self.subTest(service=name):
                self.assertEqual(self.services[name]["environment"]["DATABASE_URL"], self.template)
                config = production(self.url, "api" if name == "backend" else "worker")
                self.assertEqual(config.database_url, self.url)
                self.assertEqual(parse_qs(urlsplit(self.url).query), {
                    "host": ["gateway", "gateway2"],
                    "target_session_attrs": ["read-write"],
                    "connect_timeout": ["5"],
                })

    def test_migration(self):
        env = self.services["db-migrate"]["environment"]
        self.assertEqual(env["DATABASE_URL"], env["MIGRATION_DATABASE_URL"])
        url = env["DATABASE_URL"].replace("${POSTGRES_MIGRATOR_PASSWORD:?required}", "lab%2Funit")
        config = production(url, "migration", MIGRATION_DATABASE_URL=url)
        self.assertEqual(config.migration_database_url, url)
        with self.assertRaisesRegex(ValidationError, "MIGRATION_DATABASE_URL"):
            production(url, "migration", MIGRATION_DATABASE_URL=env["MIGRATION_DATABASE_URL"])

    def test_single_host(self):
        single = self.url.split("@/")[0] + "@db.invalid:5432/sentinel?sslmode=verify-full"
        self.assertEqual(production(single).database_url, single)
        for host in ("", "*", "db.invalid:0", "db.invalid:99999"):
            with self.assertRaises(ValidationError):
                production(single.replace("db.invalid:5432", host))

    def test_invalid_ha(self):
        for index, bad in enumerate((
            self.template, self.url.replace("unit%40sample", "%24%7BUNSET%7D"),
            self.url.replace("unit%40sample", ""), self.url.replace("unit%40sample", "password"),
            self.url.replace("sentinel_runtime", "postgres"),
            self.url.replace("sentinel_runtime", "sentinel_migrator"),
            self.url.replace("/sentinel?", "/?"), self.url.replace("gateway2", ""),
            self.url.replace("gateway2", "*"), self.url.replace("gateway2", "gateway"),
            self.url.replace("host=gateway&", ""), self.url.replace("read-write", "any"),
            self.url.replace("unit%40sample", "%00"), self.url.replace("unit%40sample", "%ZZ"),
            self.url + "&user=postgres", self.url + "&sslmode=disable",
            self.url + "&password=override", self.url + "#fragment",
        )):
            with self.subTest(case=index), self.assertRaises(ValidationError) as error:
                production(bad)
            self.assertNotIn("unit%40sample", str(error.exception))
