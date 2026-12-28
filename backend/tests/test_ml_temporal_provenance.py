"""Inert report provenance, independent of an installed or executed model."""

import json
from copy import deepcopy
from unittest.mock import patch

import pytest
from app.detection.ml import status


@pytest.fixture
def report():
    return json.loads(status.Path(status.__file__).with_name("temporal.json").read_text())


@pytest.mark.parametrize("path,value", [
    (("periods", "train", "end"), "2026-11-14T12:15:00+00:00"),
    (("periods", "train", "end"), "2026-11-14T15:00:01+03:00"),
    (("periods", "train", "end"), "2026-11-14T15:00:00.048422+03:00"),
    (("periods", "supervised", "end"), "2026-11-14T10:30:00+00:00"),
    (("periods", "test", "end"), "2026-11-14T11:00:00+00:00"),
    (("periods", "test", "start"), "2026-11-14T12:00:00"),
    (("periods", "test", "start"), "not-a-time"),
    (("periods", "train", "events"), 0),
    (("periods", "train", "entities"), True),
    (("periods", "supervised", "events"), 999),
    (("periods", "test", "events"), 2**53),
    (("vector_entities",), 999),
    (("vector_entities",), 1000.0),
])
def test_contradictory_temporal_provenance_is_unavailable(report, path, value):
    # Counts and ratios of every method are left untouched.
    row = report
    for key in path[:-1]:
        row = row[key]
    row[path[-1]] = value
    assert not status._valid_benchmark(report)


@pytest.mark.parametrize("path", [
    ("periods", "train"),
    ("periods", "supervised"),
    ("periods", "test", "end"),
    ("periods", "train", "entities"),
])
def test_partial_declared_temporal_provenance_is_unavailable(report, path):
    row = report
    for key in path[:-1]:
        row = row[key]
    del row[path[-1]]
    assert not status._valid_benchmark(report)


def test_valid_temporal_and_legacy_count_only_reports(report):
    assert status._valid_benchmark(report)
    offset = deepcopy(report)
    # Equal instants in a different timezone; this is still a later test period.
    offset["periods"]["test"]["start"] = "2026-11-14T07:00:00.048422-05:00"
    assert status._valid_benchmark(offset)
    # A historic benchmark is not a claim about the currently installed model.
    historical = deepcopy(report)
    for period in historical["periods"].values():
        for key in ("start", "end"):
            period[key] = period[key].replace("2026-", "2020-")
    assert status._valid_benchmark(historical)
    legacy = {key: report[key] for key in ("source", "production_approved", "methods")}
    legacy["periods"] = {"test": {"entities": 1000}}
    assert status._valid_benchmark(legacy)
    forest_only = deepcopy(report)
    del forest_only["methods"]["tree"]
    del forest_only["periods"]["supervised"]
    assert status._valid_benchmark(forest_only)
    # Single-instant evidence is valid within a period, but not between periods.
    forest_only["periods"]["train"]["start"] = forest_only["periods"]["train"]["end"]
    assert status._valid_benchmark(forest_only)


def test_temporal_evidence_does_not_claim_runtime_success(tenant, other_tenant, report):
    def probe(events, organization):
        assert events == []
        if organization == tenant.organization_id:
            return {"status": "empty", "model_version": "inert-v2"}, []
        assert organization == other_tenant.organization_id
        return {"status": "untrusted", "model_version": None}, []

    broken = deepcopy(report)
    broken["periods"]["train"]["end"] = broken["periods"]["test"]["start"]
    with patch.object(status, "shadow", side_effect=probe), patch.object(status, "Path") as path:
        read = path.return_value.with_name.return_value.read_text
        for fixture, expected in [(broken, None), (report, report)]:
            read.return_value = json.dumps(fixture)
            for context, runtime, version in [
                (tenant, "loaded", "inert-v2"), (other_tenant, "untrusted", None),
            ]:
                response = context.client.get(
                    "/api/v1/ml/status", headers=context.headers["analyst"],
                )
                assert response.status_code == 200
                assert response.headers["cache-control"] == "no-store"
                assert response.json() == {
                    "status": runtime, "version": version, "benchmark": expected,
                    "production_approved": False,
                }
