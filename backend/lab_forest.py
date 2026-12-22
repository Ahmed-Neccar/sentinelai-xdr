"""Offline lab trainer. LAB_FOREST_DIR must name a new absolute directory."""

import hashlib
import io
import json
import os
import sys
from pathlib import Path
from uuid import UUID


def recent_events(tenant):
    from app.db.session import SessionLocal, set_organization_context
    from sqlalchemy import text

    with SessionLocal() as db:
        db.execute(text("SET TRANSACTION READ ONLY"))
        set_organization_context(db, tenant)
        query = text("""
            SELECT organization_id, src_ip, host_id, dst_ip, dst_port, event_type, severity
            FROM security_events
            WHERE organization_id = :tenant
            ORDER BY event_time DESC, id DESC
            LIMIT 5000
        """)
        return db.execute(query, {"tenant": tenant}).mappings().all()


def training_data(events, batch_size):
    from app.detection.ml.features import extract_entity_features

    vectors = []
    probe = None
    for start in range(0, len(events), batch_size):
        batch = events[start : start + batch_size]
        rows = extract_entity_features(batch)
        if rows and probe is None:
            probe = batch
        vectors.extend(row["vector"] for row in rows)
    counts = f"events={len(events)} training_rows={len(vectors)}"
    if len(vectors) < 32 or len(set(map(tuple, vectors))) < 2:
        raise SystemExit(f"{counts} Need at least 32 entity-window rows and 2 distinct vectors.")
    return vectors, probe, counts


def train(tenant, root):
    import joblib
    from app.detection.ml import infer
    from app.detection.ml.features import FEATURE_NAMES, FEATURE_VERSION
    from sklearn.ensemble import IsolationForest

    if not root.is_absolute() or root.exists() or root.is_symlink():
        raise SystemExit("LAB_FOREST_DIR must be a new absolute directory.")
    vectors, probe, counts = training_data(recent_events(tenant), infer.MAX_EVENTS)
    model = IsolationForest(n_estimators=100, random_state=42, n_jobs=1).fit(vectors)
    buffer = io.BytesIO()
    joblib.dump(model, buffer, compress=3)
    blob = buffer.getvalue()
    if len(blob) > infer.MAX_MODEL_BYTES:
        raise SystemExit("Model exceeds inference size limit.")
    manifest = json.dumps(
        {
            "algorithm": "IsolationForest",
            "model_version": "iforest-v1",
            "feature_names": FEATURE_NAMES,
            "preprocessing_version": FEATURE_VERSION,
            "threshold": 0.0,
            "checksum_sha256": hashlib.sha256(blob).hexdigest(),
        },
        sort_keys=True,
    ).encode()
    pin = hashlib.sha256(manifest).hexdigest()
    key = f"ML_MANIFEST_SHA256_{tenant.hex.upper()}"

    root.mkdir(mode=0o700)
    folder = root / str(tenant)
    folder.mkdir(mode=0o700)
    for suffix, data in (("joblib", blob), ("json", manifest)):
        with (folder / f"isolation_forest.{suffix}").open("xb") as stream:
            stream.write(data)

    # These overrides live only in this standalone CLI process.
    infer.settings.ml_artifact_dir = str(root)
    os.environ[key] = pin
    stats, _ = infer._evaluate(probe, tenant)
    if stats["status"] != "scored":
        raise SystemExit("Artifact verification failed.")
    print(f"{counts} verified_entities={stats['entities']} anomalies={stats['anomalies']}")
    print(f"{key}={pin}")


if __name__ == "__main__":
    try:
        (argument,) = sys.argv[1:]
        organization = UUID(argument)
        destination = Path(os.environ["LAB_FOREST_DIR"])
    except (ValueError, KeyError):
        raise SystemExit("Set LAB_FOREST_DIR and run python lab_forest.py TENANT_UUID") from None
    try:
        train(organization, destination)
    except Exception:
        raise SystemExit(
            "Training or verification failed. Discard any incomplete output."
        ) from None
