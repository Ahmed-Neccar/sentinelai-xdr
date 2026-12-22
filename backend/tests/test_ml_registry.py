import sqlite3
from types import SimpleNamespace

import pytest
from app.detection.ml.registry import Registry


def actor(name, role="analyst", org="lab"):
    return SimpleNamespace(id=name, human=True, role=role, organization_id=org)


analyst = actor("a")
admin = actor("b", "administrator")


def populate(reg, reverse=False, start=0):
    for i in range(start, start + 20):
        reg.feedback(analyst, source="synthetic", entity=str(i), period=i % 20 // 10,
                     vector=[i % 2] + [0] * 5, malicious=bool(i % 2) ^ (reverse and i >= 10))


def test_shadow_lifecycle(tmp_path):
    path = tmp_path / "lab.sqlite"
    db = sqlite3.connect(path)
    reg = Registry(db, "lab", "synthetic")
    populate(reg)
    for reviewer in (analyst, actor("a", "administrator"), actor("c", "administrator", "other")):
        with pytest.raises(PermissionError):
            reg.retrain(analyst, reviewer, 0)
    first = reg.retrain(analyst, admin, 0)
    assert reg.current() is None
    with pytest.raises(PermissionError):
        reg.select_shadow(analyst, first)
    reg.select_shadow(admin, first)
    populate(reg, start=20)
    second = reg.retrain(analyst, admin, 0)
    assert reg.current() == first
    reg.select_shadow(admin, second)
    db.close()
    db = sqlite3.connect(path)
    reg = Registry(db, "lab", "synthetic")
    assert reg.current() == second
    reg.select_shadow(admin)
    assert reg.current() == first
    reference = reg.version(first)["reference"]
    assert reg.score(analyst, reference)["drift"] == []
    assert reg.score(analyst, reference[:2])["predictions"] == [0, 1]
    assert reg.score(analyst, [[9] + [0]*5]*10)["drift"] == ["auth_failure_count"]
    with pytest.raises(ValueError):
        Registry(db, "lab", "real").version(first)
    with pytest.raises(ValueError):
        reg.feedback(analyst, source="real", entity="x", period=2, vector=[0]*6, malicious=True)
    db.execute("UPDATE versions SET payload='{}'")
    with pytest.raises(ValueError):
        reg.score(analyst, reference)
    db.close()


def test_failed_validation():
    reg = Registry(sqlite3.connect(":memory:"), "lab", "synthetic")
    populate(reg, reverse=True)
    version = reg.retrain(analyst, admin, 0)
    assert reg.version(version)["f1"] == 0
    with pytest.raises(ValueError):
        reg.select_shadow(admin, version)
    assert reg.current() is None


@pytest.mark.parametrize("sources", [("real",), ("real", "synthetic"), (None,)])
def test_legacy_training_rejects_unreviewed_labels(sources):
    from app.detection.ml.train import train_from_events

    events = [dict(label=True, label_source=s) if s else dict(label=True) for s in sources]
    with pytest.raises(ValueError, match="registry|label_source"):
        train_from_events(events)
