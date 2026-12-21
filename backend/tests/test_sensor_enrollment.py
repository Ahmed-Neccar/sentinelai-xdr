import re

from app.api.v1.auth import LoginRequest
from app.api.v1.users import UserCreate
from app.response.enrollment import SENSOR_DOMAIN, account_slug, new_sensor_login


def test_slug_is_safe_whatever_the_computer_is_called() -> None:
    assert account_slug("Muhasebe PC #2") == "muhasebe-pc-2"
    assert account_slug("  Ahmed'in Dizüstü  ") == "ahmed-in-diz-st"
    assert account_slug("../../etc/passwd") == "etc-passwd"
    assert account_slug("@@@") == "computer"
    assert len(account_slug("x" * 200)) == 24
    assert re.fullmatch(r"[a-z0-9]+(-[a-z0-9]+)*", account_slug("a  --  b"))


def test_generated_login_is_unique_strong_and_accepted_by_the_api_schemas() -> None:
    first_email, first_password = new_sensor_login("Lab PC")
    second_email, second_password = new_sensor_login("Lab PC")
    assert first_email != second_email and first_password != second_password
    assert first_email.startswith("sensor-lab-pc-") and first_email.endswith("@" + SENSOR_DOMAIN)
    assert len(first_password) >= 40
    # The same values must pass the validation used at account creation and sign-in.
    UserCreate(email=first_email, password=first_password, roles=["ingestion_service"])
    LoginRequest(email=first_email, password=first_password)


def test_reconnect_preserves_one_enrolled_sensor(tenant) -> None:
    from datetime import UTC, datetime, timedelta
    from uuid import UUID

    from app.models import IngestionJob
    from app.notifications.health import SENSOR_SILENT_AFTER, silent_sensors
    from tests.test_response_workflow_api import Sensor, _role

    with tenant.session() as db:
        _role(db, "ingestion_service")
        db.commit()

    registry = "/api/v1/ingest/live/sensors"
    headers = tenant.headers["administrator"]
    enrollment = tenant.client.post(
        f"{registry}/enrollment", headers=headers, json={"name": "Lab PC"}
    )
    assert enrollment.status_code == 201
    account = enrollment.json()
    sensor = Sensor(tenant.client, tenant.slug, account["email"], account["password"])
    sensor.start([])
    sensor.heartbeat()

    def registration() -> dict:
        response = tenant.client.get(registry, headers=headers)
        assert response.status_code == 200
        (row,) = response.json()
        assert row["sensor_id"] == sensor.sensor_id
        assert row["identity_verified"]
        return row

    first = registration()
    job_id = UUID(sensor.job_id)

    def miss_heartbeats() -> None:
        now = datetime.now(UTC)
        with tenant.session() as db:
            job = db.get(IngestionJob, job_id)
            job.last_heartbeat_at = now - SENSOR_SILENT_AFTER - timedelta(seconds=1)
            db.flush()
            assert [item.id for item in silent_sensors(db, now)] == [job_id]
            db.commit()

    miss_heartbeats()
    sensor.heartbeat()
    with tenant.session() as db:
        assert not silent_sensors(db, datetime.now(UTC))

    miss_heartbeats()
    sensor.start([])
    assert UUID(sensor.job_id) != job_id
    sensor.heartbeat()
    recovered = registration()
    for field in ("enrolled_at", "key_fingerprint", "credential_email"):
        assert recovered[field] == first[field]
    assert recovered["last_seen_at"] > first["last_seen_at"]
