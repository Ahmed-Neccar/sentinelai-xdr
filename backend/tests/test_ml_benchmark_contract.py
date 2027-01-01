import json
from unittest.mock import patch

from app.detection.ml import status


def test_benchmark_contract(tenant):
    def request():
        response = tenant.client.get("/api/v1/ml/status", headers=tenant.headers["analyst"])
        assert response.status_code == 200
        assert response.headers["cache-control"] == "no-store"
        return response.json()

    row = dict(tp=2, fp=1, fn=2, tn=5, precision=2 / 3, recall=0.5, f1=4 / 7, fpr=1 / 6)
    periods = {"test": {"entities": 10}}
    valid = {
        "source": "synthetic", "production_approved": False,
        "periods": periods, "methods": {"forest": row}, "extra": ["preserved"],
    }
    bundled = json.loads(status.Path(status.__file__).with_name("temporal.json").read_text())
    invalid = [
        {}, None, [], True, "private/path", {"periods": periods}, {"methods": valid["methods"]},
        *[dict(valid, periods=p) for p in (None, [], {}, {"test": None}, {"test": {}})],
        *[dict(valid, periods={"test": {"entities": n}}) for n in (None, True, "1", -1, 0, 1.5)],
        *[dict(valid, methods=m) for m in (None, False, [], {}, {" ": row}, {"tree": None})],
    ]
    for field in row:
        for value in (None, False, "0", [], {}, -1, 0.5 if field == "fp" else 1.1):
            invalid.append(dict(valid, methods={"forest": row, "tree": {**row, field: value}}))
        incomplete = row.copy()
        del incomplete[field]
        invalid.append(dict(valid, methods={"tree": incomplete}))

    stats = {"status": "empty", "model_version": "synthetic-v2"}
    expected = dict(status="loaded", version="synthetic-v2", production_approved=False)
    with (
        patch.object(status, "shadow", return_value=(stats, [])) as shadow,
        patch.object(status, "Path") as path,
    ):
        read = path.return_value.with_name.return_value.read_text
        for report in (valid, bundled):
            read.return_value = json.dumps(report)
            assert request() == dict(expected, benchmark=report)
        shadow.assert_called_with([], tenant.organization_id)
        for report in invalid:
            read.return_value = json.dumps(report)
            assert request() == dict(expected, benchmark=None), report
        for raw in ("", "{", '{"extra":1e999}', json.dumps(valid | {"extra": float("nan")})):
            read.return_value = raw
            assert request() == dict(expected, benchmark=None)
        stats["status"] = "untrusted"
        read.side_effect = OSError("private/path")
        assert request() == dict(expected, status="untrusted", benchmark=None)
        read.side_effect = None
        read.return_value = json.dumps(valid)
        stats.update(status="empty", model_version="lab-counts-v1")
        assert request() == dict(expected, version="lab-counts-v1", benchmark=None)
