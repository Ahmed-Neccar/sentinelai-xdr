"""Validate synthetic temporal benchmark evidence via the authenticated offline API."""

import json
from unittest.mock import patch

import pytest
from app.detection.ml import status


@pytest.fixture
def benchmark():
    return json.loads(status.Path(status.__file__).with_name("temporal.json").read_text())


def request_benchmark(tenant, report):
    stats = {"status": "empty", "model_version": "iforest-v1"}
    with (
        patch.object(status, "shadow", return_value=(stats, [])) as shadow,
        patch.object(status, "Path") as path,
    ):
        path.return_value.with_name.return_value.read_text.return_value = json.dumps(report)
        response = tenant.client.get("/api/v1/ml/status", headers=tenant.headers["analyst"])
        shadow.assert_called_once_with([], tenant.organization_id)
    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    payload = response.json()
    assert payload["status"] == "loaded"
    assert payload["version"] == "iforest-v1"
    assert payload["production_approved"] is False
    return payload["benchmark"]


@pytest.mark.parametrize("field,value", [
    ("fp", 1001),
    ("tp", True),
    ("fn", -1),
    ("tn", 888.5),
    ("tn", 887),
    ("precision", 0.99),
    ("recall", 0.99),
    ("f1", 0.99),
    ("fpr", 0.99),
])
def test_inconsistent_method_is_not_published(tenant, benchmark, field, value):
    benchmark["methods"]["forest"][field] = value
    assert request_benchmark(tenant, benchmark) is None


def test_missing_count_is_not_published(tenant, benchmark):
    del benchmark["methods"]["forest"]["tp"]
    assert request_benchmark(tenant, benchmark) is None


def test_different_label_population_is_not_comparable(tenant, benchmark):
    # All metrics agree with these counts, but the same test population cannot
    # contain 79 positives for one method and 80 positives for other methods.
    benchmark["methods"]["forest"].update(
        fn=75, tn=889, recall=4 / 79, f1=8 / 115, fpr=32 / 921,
    )
    assert request_benchmark(tenant, benchmark) is None


def test_undefined_denominators_are_not_claimed_as_zero(tenant, benchmark):
    benchmark["methods"] = {"forest": dict(
        tp=0, fp=0, fn=0, tn=1000, precision=0, recall=0, f1=0, fpr=0,
    )}
    assert request_benchmark(tenant, benchmark) is None


@pytest.mark.parametrize("field,value", [
    ("source", "real"),
    ("source", None),
    ("production_approved", True),
    ("production_approved", 0),
])
def test_invalid_benchmark_provenance_is_not_published(tenant, benchmark, field, value):
    benchmark[field] = value
    assert request_benchmark(tenant, benchmark) is None


def test_valid_benchmark_metadata_is_preserved(tenant, benchmark):
    benchmark["extra"] = ["preserved"]
    assert request_benchmark(tenant, benchmark) == benchmark


def test_coherent_boundary_is_valid(tenant, benchmark):
    # Both classes and a nonempty predicted-positive population exist.
    benchmark["methods"] = {"forest": dict(
        tp=1, fp=0, fn=0, tn=999, precision=1, recall=1, f1=1, fpr=0,
    )}
    assert request_benchmark(tenant, benchmark) == benchmark


def test_zero_ratios_with_defined_denominators_are_valid(tenant, benchmark):
    benchmark["methods"] = {"forest": dict(
        tp=0, fp=2, fn=1, tn=997, precision=0, recall=0, f1=0, fpr=2 / 999,
    )}
    assert request_benchmark(tenant, benchmark) == benchmark


def test_unrepresentable_entity_count_is_not_published(tenant, benchmark):
    benchmark["periods"]["test"]["entities"] = 2**53 + 1
    benchmark["methods"] = {"forest": dict(
        tp=1, fp=0, fn=0, tn=2**53, precision=1, recall=1, f1=1, fpr=0,
    )}
    assert request_benchmark(tenant, benchmark) is None
