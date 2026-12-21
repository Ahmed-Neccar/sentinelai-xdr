"""Render from repo root for a pre-provisioned DB behind two HAProxy hosts.

Supply URL-encoded passwords at runtime. Run migrations once through the
writer endpoint. Backup and restore remain external cluster operations.
"""
import json
from pathlib import Path

import yaml


ROOT = Path(__file__).resolve().parents[1]


def render():
    stack = yaml.safe_load((ROOT / "compose.yaml").read_text(encoding="utf8"))
    services = stack["services"]
    for name in ("postgres", "db-provision", "backup", "restore"):
        del services[name]
    del stack["volumes"]["postgres_data"]
    overlay = json.loads((ROOT / "deploy/compose.workers.json").read_text())["services"]
    for name, overrides in overlay.items():
        services[name].update(overrides)
    for name in ("db-migrate", "backend", "worker", "celery-beat"):
        service = services[name]
        deps = service.get("depends_on", {})
        for removed in ("postgres", "db-provision"):
            deps.pop(removed, None)
        if not deps:
            service.pop("depends_on", None)
        migration = name == "db-migrate"
        role = "sentinel_migrator" if migration else "sentinel_runtime"
        password = "POSTGRES_MIGRATOR_PASSWORD" if migration else "POSTGRES_APP_PASSWORD"
        url = (f"postgresql+psycopg://{role}:${{{password}:?required}}@/sentinel"
               "?host=gateway&host=gateway2&target_session_attrs=read-write&connect_timeout=5")
        service["environment"]["DATABASE_URL"] = url
        if migration:
            service["environment"]["MIGRATION_DATABASE_URL"] = url
    return stack


if __name__ == "__main__":
    print(json.dumps(render(), indent=2))
