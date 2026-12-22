from types import SimpleNamespace
from uuid import uuid4

from app.detection.ml import status
from fastapi import Response


def test_status_and_temporal_evidence(monkeypatch):
    tenant = uuid4()

    def probe(events, organization):
        assert events == [] and organization == tenant
        return {"status": "empty", "model_version": "iforest-v1"}, []

    monkeypatch.setattr(status, "shadow", probe)
    response = Response()
    data = status.ml_status(SimpleNamespace(organization_id=tenant), response)
    assert data["status"] == "loaded" and not data["production_approved"]
    assert response.headers["cache-control"] == "no-store"
    report = data["benchmark"]
    assert report["periods"]["train"]["end"] < report["periods"]["test"]["start"]
    assert report["vector_entities"] == 1000 and len(report["families"]) == 16
    assert report["cpu_seconds"] > 0 and report["python_peak_bytes"] > 0
    assert report["periods"]["supervised"]["end"] < report["periods"]["train"]["start"]
    assert report["methods"]["tree"]["f1"] > report["methods"]["forest"]["f1"]
    assert report["methods"]["tree"]["fp"] < report["methods"]["forest"]["fp"]
    for name in ("tree", "threshold", "rules", "forest"):
        row = report["methods"][name]
        tp, fp = row["tp"], row["fp"]
        assert tp + row["fn"] == 80 and fp + row["tn"] == 920
        assert row["precision"] == tp / (tp + fp)
        assert row["recall"] == tp / 80 and row["fpr"] == fp / 920
        assert abs(row["f1"] - 2 * tp / (tp + fp + 80)) < 1e-10
