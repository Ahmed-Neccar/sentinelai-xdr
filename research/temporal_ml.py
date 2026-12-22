"""Run from root with backend on PYTHONPATH. Independent synthetic periods."""
import json
import time
import tracemalloc
from datetime import timedelta
from pathlib import Path

from app.detection.ml.candidate import fit_candidate, predict as classify
from sentinel_eval.methods import entity_vectors, fit_forest, run_forest, run_rules, run_threshold
from sentinel_eval.metrics import Confusion
from sentinel_eval.simulate import HORIZON, Simulation


def measure(size=1000):
    train = Simulation(71, size, 0)
    supervised = Simulation(70, size, .08)
    for event in supervised.events:
        event["event_time"] -= timedelta(seconds=HORIZON)
    features = entity_vectors(supervised.events)
    candidate = fit_candidate([features[e.entity_id] for e in supervised.entities],
                              [int(e.malicious) for e in supervised.entities])
    test = Simulation(72, size, .08)
    for event in test.events:
        event["event_time"] += timedelta(seconds=HORIZON)
    periods = {}
    for name, batch in (("supervised", supervised), ("train", train), ("test", test)):
        batch.events.sort(key=lambda e: e["event_time"])
        periods[name] = dict(start=batch.events[0]["event_time"].isoformat(),
                             end=batch.events[-1]["event_time"].isoformat(),
                             events=len(batch.events), entities=len(batch.entities))
    assert periods["train"]["end"] < periods["test"]["start"]
    model = fit_forest(list(entity_vectors(train.events).values()), .02)
    vectors = entity_vectors(test.events)
    results = {}
    for name, predict in (
        ("tree", lambda: {key for key, v in vectors.items() if classify(candidate, v)}),
        ("threshold", lambda: run_threshold(vectors)),
        ("rules", lambda: set(run_rules(test.events))),
        ("forest", lambda: run_forest(model, vectors)),
    ):
        start = time.perf_counter()
        flags = predict()
        elapsed = time.perf_counter() - start
        counts = Confusion()
        missed = set()
        for entity in test.entities:
            hit = entity.entity_id in flags
            counts.add(hit, entity.malicious)
            if entity.malicious and not hit:
                missed.add(entity.role)
        results[name] = dict(vars(counts), precision=counts.precision, recall=counts.recall,
                             f1=counts.f1, fpr=counts.false_positive_rate,
                             prediction_ms_excluding_vectors=round(elapsed*1000, 2),
                             families_with_misses=sorted(missed))
    return dict(source="synthetic", production_approved=False, periods=periods,
                setup="Tree seed 70 labeled 8% depth 6 min leaf 3, independent populations, forest/test seeds 71/72, clean train, 8% test, failures>=10 or ports>=20, "
                      "default rules, IsolationForest seed 42 contamination .02 score<0",
                vector_entities=len(vectors), families=sorted({e.role for e in test.entities if e.malicious}),
                methods=results)


if __name__ == "__main__":
    tracemalloc.start()
    start = time.process_time()
    report = measure()
    report.update(cpu_seconds=time.process_time()-start, python_peak_bytes=tracemalloc.get_traced_memory()[1])
    path = Path("backend/app/detection/ml/temporal.json")
    path.write_text(json.dumps(report, indent=2)+"\n", encoding="utf8")
