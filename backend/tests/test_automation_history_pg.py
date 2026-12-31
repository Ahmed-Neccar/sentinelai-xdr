"""Explicitly opt-in disposable lab; never run against a developer or production database."""

import os
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.parse import urlsplit

import pytest
from sqlalchemy import select, text


def test_durable_simulation_history(request):
    if os.getenv("V3_LAB_ISOLATED") != "1":
        pytest.skip("Requires independently provisioned isolated lab")
    assert os.name == "posix" and Path("/.dockerenv").is_file()
    raw = os.environ["DATABASE_URL"]
    url = urlsplit(raw)
    assert (
        url.scheme == "postgresql+psycopg"
        and url.hostname == "v3-lab-pg"
        and url.port == 5432
        and url.username == "sentinel_runtime"
        and url.path == "/sentinel_v3_lab"
        and not url.query
        and not url.fragment
    )
    assert os.environ["MFA_TEST_DATABASE_URL"] == raw
    assert os.getenv("SENTINEL_ENV") == "development"
    redis_raw = os.environ["REDIS_URL"]
    redis_url = urlsplit(redis_raw)
    assert (
        redis_url.scheme == "redis"
        and redis_url.hostname == "v3-lab-redis"
        and redis_url.port == 6379
        and redis_url.path == "/0"
        and not redis_url.query
        and not redis_url.fragment
    )
    assert os.getenv("SENTINEL_JOB_RUNNER") == "celery"
    assert os.getenv("SENTINEL_DEFAULT_ORGANIZATION_SLUG") == "v3-lab-default"
    assert os.getenv("UPLOAD_DIR") == "/tmp/v3-lab/uploads"  # noqa: S108 - explicit isolated container
    assert os.getenv("ML_ARTIFACT_DIR") == "/tmp/v3-lab/ml"  # noqa: S108 - explicit isolated container
    for key in (
        "SENTINEL_LICENSE_PUBLIC_KEY",
        "AI_CLOUD_KEY",
        "OIDC_ISSUER",
        "OIDC_CLIENT_ID",
        "OIDC_CLIENT_SECRET",
        "SENTINEL_AUTO_CASES",
        "SENTINEL_BOOTSTRAP_ADMIN_EMAIL",
        "SENTINEL_BOOTSTRAP_ADMIN_PASSWORD",
    ):
        assert not os.getenv(key)
    for key in ("AI_ALLOW_CLOUD", "ASSISTANT_ENABLED", "ML_SCORING_ENABLED"):
        assert os.getenv(key, "false").lower() in ("false", "0")
    marker = os.environ["V3_LAB_IDENTITY_TOKEN"]
    assert len(marker) >= 32

    import redis
    from app.automation.store import KEY
    from app.core.config import settings
    from app.db.session import SessionLocal
    from app.main import app
    from app.models import SystemSetting
    from fastapi.testclient import TestClient

    assert settings.database_url == raw and settings.redis_url == redis_raw
    with redis.Redis.from_url(redis_raw, decode_responses=True) as cache:
        assert cache.get("v3-lab-identity") == marker
    with SessionLocal() as db:
        assert db.execute(
            text(
                "SELECT current_database(), current_user, rolsuper, rolbypassrls "
                "FROM pg_roles WHERE rolname=current_user"
            )
        ).one() == ("sentinel_v3_lab", "sentinel_runtime", False, False)
        assert db.scalar(text("SELECT token FROM v3_lab_guard.identity")) == marker
        assert db.execute(text("SELECT id::text, slug FROM organizations")).all() == [
            ("00000000-0000-4000-8000-000000000001", "default")
        ]
    tenant = request.getfixturevalue("tenant")
    other = request.getfixturevalue("other_tenant")
    url = "/api/v1/automation"
    events = {"sample": "demo-1"}
    analyst = tenant.headers["analyst"]
    admin = tenant.headers["administrator"]
    plan = dict(
        book="triage",
        base=0,
        trigger="alert",
        scope="lab-a",
        minimum=1,
        ttl_minutes=5,
        steps=[dict(action="local_case", seconds=1), dict(action="notification_draft", seconds=1)],
    )

    def post():
        client = TestClient(app)
        try:
            return client.post(url, json=plan, headers=analyst).status_code
        finally:
            client.close()

    with ThreadPoolExecutor(max_workers=2) as pool:
        assert sorted(pool.map(lambda _: post(), range(2))) == [200, 409]
    path = url + "/triage/1/"
    with TestClient(app) as client:
        initial = client.post(path + "simulate", json=events, headers=analyst)
        assert initial.status_code == 200
        assert [a["state"] for a in initial.json()["artifacts"]] == ["open", "unsent"]
    with TestClient(app) as client:
        assert client.post(path + "simulate", json=events, headers=analyst).json() == initial.json()
        state = client.get(url, headers=analyst).json()
        assert len(state["versions"]) == 1
        assert len(state["versions"][0]["audit"]) == 2
        assert client.get(url, headers=other.headers["analyst"]).json()["versions"] == []
        assert (
            client.post(
                path + "rollback", json=events, headers=other.headers["administrator"]
            ).status_code
            == 409
        )
        assert (
            client.post(path + "rollback", json=events, headers=admin).json()["status"]
            == "rolled_back"
        )
        assert (
            client.post(
                url,
                json=plan | {"base": 1, "steps": [{"action": "simulate_failure", "seconds": 1}]},
                headers=admin,
            ).status_code
            == 200
        )
        second = url + "/triage/2/"
        assert client.post(second + "approve", headers=admin).status_code == 403
        assert client.post(second + "approve", headers=analyst).status_code == 403
        assert client.post(second + "simulate", json=events, headers=analyst).status_code == 409
    with tenant.session() as db:
        row = db.scalar(select(SystemSetting).where(SystemSetting.key == KEY))
        assert row is not None
        assert row.organization_id == tenant.organization_id
        assert row.value["rows"][0]["runs"]["demo-1"]["status"] == "rolled_back"
        assert len(row.value["rows"][0]["audit"]) == 3
        assert row.value["rows"][1]["approved_by"] is None
    with other.session() as db:
        assert (
            db.scalar(
                select(SystemSetting).where(
                    SystemSetting.key == KEY,
                    SystemSetting.organization_id == tenant.organization_id,
                )
            )
            is None
        )
