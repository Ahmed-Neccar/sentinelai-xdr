"""Offline ASGI contract. No trained model, artifact deserialization or provider."""

import json
from datetime import UTC, datetime
from uuid import uuid4

import joblib
import numpy as np
import pytest
from app.detection import run
from app.detection.ml import infer
from app.models import IngestionJob, SecurityEvent
from sklearn import ensemble


class OfflineScores:
    n_features_in_ = len(infer.FEATURE_NAMES)
    estimators_ = (None,)
    max_samples_ = 2

    def __init__(self, values):
        self.values = values
        self.calls = 0

    def decision_function(self, vectors):
        self.calls += 1
        assert len(vectors) == 2
        if isinstance(self.values, Exception):
            raise self.values
        return self.values


@pytest.fixture
def offline(tenant, monkeypatch, tmp_path):
    monkeypatch.setattr(infer.settings, "ml_artifact_dir", str(tmp_path))
    monkeypatch.setattr(infer.settings, "ml_scoring_enabled", True)
    monkeypatch.delenv("ML_LAB_BASELINE", raising=False)
    pin = "ML_MANIFEST_SHA256_" + tenant.organization_id.hex.upper()
    monkeypatch.setenv(pin, "0" * 64)
    # Replace both boundaries before any requests. No artifact is read or loaded.
    monkeypatch.setattr(ensemble, "IsolationForest", OfflineScores)
    monkeypatch.setattr(joblib, "load", lambda _: pytest.fail("Unexpected deserialization"))
    monkeypatch.setattr(run, "load_enabled_specs", lambda _: [])
    return pin


def install(monkeypatch, values, **changes):
    meta = dict(algorithm="IsolationForest", model_version="iforest-v1",
                feature_names=infer.FEATURE_NAMES, preprocessing_version=infer.FEATURE_VERSION,
                threshold=0.0, checksum_sha256="placeholder")
    meta.update(changes)
    model = OfflineScores(values)

    def fixture_bytes(path, limit, digest):
        if path.suffix == ".json":
            return json.dumps(meta).encode()
        assert path.suffix == ".joblib"
        return b""

    monkeypatch.setattr(infer, "_verified", fixture_bytes)
    monkeypatch.setattr(joblib, "load", lambda _: model)
    return model


def read(t, path):
    response = t.client.get("/api/v1/" + path, headers=t.headers["analyst"])
    assert response.status_code == 200
    return response.json()


def runtime(t, expected, version=None):
    result = read(t, "ml/status")
    assert result["status"] == expected
    assert result["version"] == version
    assert result["production_approved"] is False
    assert not {"anomalies", "min_score", "entities", "threshold"} & result.keys()


def batch(t):
    with t.session() as db:
        job = IngestionJob(
            id=uuid4(), organization_id=t.organization_id, original_filename="offline.json",
            stats={"accepted": 2}, status="completed",
        )
        db.add(job)
        db.flush()
        key = job.id
        for host in ("local-a.invalid", "local-b.invalid"):
            db.add(SecurityEvent(
                organization_id=t.organization_id, host_id=host, event_type="lab.test",
                event_time=datetime.now(UTC), ingestion_job_id=key,
            ))
        db.flush()
        assert run.run_detection_for_job(db, key) == 0
        db.commit()
    job_data = read(t, f"ingest/jobs/{key}")
    assert read(t, "ingest/jobs")["items"][0]["stats"] == job_data["stats"]
    assert job_data["stats"]["accepted"] == 2
    assert read(t, "detections")["total"] == 0
    result = job_data["stats"]["ml_shadow"]
    encoded = json.dumps(result, allow_nan=False)
    assert ".invalid" not in encoded and "private" not in encoded
    return result


@pytest.mark.parametrize("state", ["disabled", "untrusted", "missing"])
def test_no_model(tenant, offline, monkeypatch, state):
    if state == "disabled":
        monkeypatch.setattr(infer.settings, "ml_scoring_enabled", False)
    elif state == "untrusted":
        monkeypatch.delenv(offline)
    runtime(tenant, state)
    stats = batch(tenant)
    assert {k: v for k, v in stats.items() if k != "ueba"} == {"status": state}


@pytest.mark.parametrize("change", [
    {"threshold": float("nan")}, {"threshold": True}, {"feature_names": ["bad"]},
    {"model_version": "other"}, {"preprocessing_version": "unsupported"},
])
def test_invalid_metadata(tenant, offline, monkeypatch, change):
    model = install(monkeypatch, [], **change)
    runtime(tenant, "invalid")
    assert batch(tenant)["status"] == "invalid"
    assert model.calls == 0


@pytest.mark.parametrize("scores,expected", [
    (np.array([-0.25, 0.0]), "scored"),
    (np.array([-0.25, np.nan]), "invalid"),
    ([0.1, float("inf")], "invalid"),
    ([-0.2], "invalid"),
    ([-0.25, True], "invalid"),
    (["-0.25", "0.1"], "invalid"),
    (RuntimeError("private failure"), "error"),
], ids=["finite", "nan", "inf", "short", "boolean", "text", "exception"])
def test_job_outcome(tenant, offline, monkeypatch, scores, expected):
    model = install(monkeypatch, scores)
    runtime(tenant, "loaded", "iforest-v1")
    assert model.calls == 0
    stats = batch(tenant)
    assert model.calls == 1
    assert stats.pop("ueba")["status"] == "cold_start"
    assert stats["status"] == expected
    if expected == "scored":
        assert stats == dict(
            status="scored", model_version="iforest-v1", events=2, entities=2,
            truncated=False, anomalies=1, min_score=-0.25, threshold=0.0,
        )
    else:
        assert stats == {"status": expected}


@pytest.mark.parametrize("values, expected, minimum, anomalies", [
    pytest.param(np.array([-0.5, 0.25], dtype=np.float32), "scored", -0.5, 1,
                 id="float32-real"),
    pytest.param(np.array([1, 2], dtype=np.int64), "scored", 1.0, 0,
                 id="int64-real"),
    pytest.param([-0.5, np.bool_(False)], "invalid", None, None,
                 id="numpy-boolean"),
    pytest.param([-0.5, np.complex128(0.25)], "invalid", None, None,
                 id="complex"),
    pytest.param(np.array([[-0.5], [0.25]]), "invalid", None, None,
                 id="nested-array"),
    pytest.param([-0.5, 0.25, 0.0], "invalid", None, None,
                 id="too-many"),
    pytest.param([-0.5, np.float32(-np.inf)], "invalid", None, None,
                 id="partial-negative-infinity"),
    pytest.param([-0.5, -0.75], "scored", -0.75, 2,
                 id="one-shot"),
])
def test_mix_independent_numeric_contract(
    tenant, offline, monkeypatch, values, expected, minimum, anomalies, request,
):
    # The existing harness substitutes all artifact boundaries; no deserialization.
    if request.node.callspec.id == "one-shot":
        values = iter(values)
    model = install(monkeypatch, values)
    runtime(tenant, "loaded", "iforest-v1")
    assert model.calls == 0
    stats = batch(tenant)
    assert model.calls == 1
    assert stats.pop("ueba")["status"] == "cold_start"
    if expected == "invalid":
        # Even a previous valid anomalous score cannot leak partial results.
        assert stats == {"status": "invalid"}
    else:
        assert stats == dict(
            status="scored", model_version="iforest-v1", events=2, entities=2,
            truncated=False, anomalies=anomalies, min_score=minimum, threshold=0.0,
        )
