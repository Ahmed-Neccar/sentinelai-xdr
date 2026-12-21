from deploy.ha_stack import render
from deploy.patroni_config import NODES, patroni
from sqlalchemy import create_engine


def test_ha_stack():
    services = render()["services"]
    assert "postgres" not in services
    for service in services.values():
        assert set(service.get("depends_on", {})) <= services.keys()
    assert services["worker"]["deploy"]["replicas"] == 3
    assert services["celery-beat"]["deploy"]["replicas"] == 1
    for name in ("backend", "worker", "celery-beat", "db-migrate"):
        env = services[name]["environment"]
        url = env["DATABASE_URL"]
        if name == "db-migrate":
            assert env["MIGRATION_DATABASE_URL"] == url
        engine = create_engine(url)
        params = engine.dialect.create_connect_args(engine.url)[1]
        assert params["target_session_attrs"] == "read-write"
        assert params["host"] == "gateway,gateway2"
        assert params["password"].endswith(":?required}")
        for node in NODES:
            rules = patroni(node)["postgresql"]["pg_hba"]
            for gateway in params["host"].split(","):
                assert any(f" {gateway} " in rule and params["user"] in rule for rule in rules)
