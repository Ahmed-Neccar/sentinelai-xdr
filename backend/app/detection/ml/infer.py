"""Shadow inference. Pin the trusted training manifest SHA256 outside the artifact
directory in ML_MANIFEST_SHA256_<uppercase organization UUID without hyphens>.
Each tenant uses ML_ARTIFACT_DIR/<canonical organization UUID>/.
"""

import hashlib
import io
import json
import math
import os
from pathlib import Path
from uuid import UUID

from app.core.config import settings
from app.detection.ml.features import FEATURE_NAMES, FEATURE_VERSION, extract_entity_features

MAX_EVENTS = 512
MAX_MODEL_BYTES = 8 * 1024 * 1024


def _verified(path, limit, digest):
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit or hashlib.sha256(data).hexdigest() != digest:
        raise ValueError("Invalid artifact")
    return data


def _evaluate(events, tenant):
    pin = os.getenv(f"ML_MANIFEST_SHA256_{tenant.hex.upper()}")
    if not pin:
        return {"status": "untrusted"}, []
    root = Path(settings.ml_artifact_dir) / str(tenant)
    meta = json.loads(_verified(root / "isolation_forest.json", 65536, pin))
    threshold = meta.get("threshold")
    if (
        meta.get("algorithm") != "IsolationForest"
        or meta.get("model_version") != "iforest-v1"
        or meta.get("feature_names") != FEATURE_NAMES
        or meta.get("preprocessing_version") != FEATURE_VERSION
        or type(threshold) not in (int, float)
        or not math.isfinite(threshold)
    ):
        return {"status": "invalid"}, []
    blob = _verified(root / "isolation_forest.joblib", MAX_MODEL_BYTES, meta["checksum_sha256"])
    import joblib
    from sklearn.ensemble import IsolationForest

    model = joblib.load(io.BytesIO(blob))
    if (
        type(model) is not IsolationForest
        or model.n_features_in_ != len(FEATURE_NAMES)
        or not 1 <= len(model.estimators_) <= 100
        or model.max_samples_ > 256
    ):
        return {"status": "invalid"}, []
    model.n_jobs = 1
    sample = [e for e in events[:MAX_EVENTS] if str(e.get("organization_id")) == str(tenant)]
    rows = extract_entity_features(sample)
    stats = dict(
        status="empty",
        events=len(sample),
        truncated=len(events) > MAX_EVENTS,
        entities=len(rows),
        model_version=meta["model_version"],
    )
    if not rows:
        return stats, []
    scores = model.decision_function([r["vector"] for r in rows])
    findings = []
    for row, value in zip(rows, scores, strict=True):
        score = float(value)
        if not math.isfinite(score):
            return {"status": "invalid"}, []
        if score < threshold:
            findings.append({"entity": row["entity"], "score": score})
    stats.update(
        status="scored", anomalies=len(findings), min_score=float(min(scores)), threshold=threshold
    )
    return stats, findings


def shadow(events, organization_id):
    if not settings.ml_scoring_enabled:
        return {"status": "disabled"}, []
    if not organization_id:
        return {"status": "unscoped"}, []
    try:
        return _evaluate(events, UUID(str(organization_id)))
    except FileNotFoundError:
        return {"status": "missing"}, []
    except (ValueError, KeyError, TypeError, AttributeError):
        return {"status": "invalid"}, []
    except Exception:
        return {"status": "error"}, []


def score_events(events, organization_id=None):
    return shadow(events, organization_id)[1]
