"""Offline rehearsal only. No authority to approve a pilot."""
import re
import sqlite3
from contextlib import closing
from hashlib import sha256
from pathlib import Path

from scripts.c4_review import reference


def measure(labels, predictions):
    def index(rows):
        result = {}
        for key, value in rows:
            if not reference(key) or key in result or type(value) is not bool:
                raise ValueError("invalid observation")
            result[key] = value
        return result

    truth, actual = index(labels), index(predictions)
    if truth.keys() != actual.keys() or len(set(truth.values())) != 2:
        raise ValueError("matched observations of both classes required")
    positive = {k for k in truth if truth[k]}
    alerts = {k for k in actual if actual[k]}
    tp, fp = len(positive & alerts), len(alerts - positive)
    return dict(tp=tp, fp=fp, fn=len(positive - alerts), tn=len(truth.keys() - positive - alerts),
                precision=tp / len(alerts) if alerts else None,
                recall=tp / len(positive), fpr=fp / (len(truth) - len(positive)))


def rehearse(operator):
    if not reference(operator):
        raise ValueError("operator")
    candidate = sha256(Path(__file__).read_bytes()).hexdigest()
    runs = []
    for number in (1, 2):
        with closing(sqlite3.connect(":memory:")) as db:
            db.execute("create table sample(id text primary key, label int, alert int)")
            db.execute("insert into sample values ('base',0,0)")
            db.commit()
            db.executemany("insert into sample values (?,?,?)",
                           [('evt1',1,1), ('evt2',1,0), ('evt3',0,1), ('evt4',0,0)])
            rows = db.execute("select * from sample order by id").fetchall()
            metrics = measure([(k, bool(y)) for k,y,a in rows], [(k, bool(a)) for k,y,a in rows])
            db.rollback()
            if db.execute("select * from sample").fetchall() != [('base',0,0)]:
                raise ValueError("rollback")
            runs.append(dict(run=number, metrics=metrics, rollback="baseline restored",
                             evidence=sha256(repr(rows).encode()).hexdigest()))
    if runs[0]["evidence"] != runs[1]["evidence"] or runs[0]["metrics"] != runs[1]["metrics"]:
        raise ValueError("replay mismatch")
    return dict(simulation=True, script_sha256=candidate, operator=operator, runs=runs)


def customer_gaps(candidate, packet):
    if not re.fullmatch("[0-9a-f]{40}", candidate) or packet.get("candidate") != candidate:
        return ["candidate"]
    gaps = [key for key in ("permission", "scope", "pilot_record", "feedback_register",
                            "written_acceptance", "customer_signer") if not reference(packet.get(key))]
    rows = packet.get("feedback")
    if not isinstance(rows, list) or packet.get("register_complete") is not True:
        return gaps + ["feedback"]
    seen = set()
    for i, row in enumerate(rows):
        if (not isinstance(row, dict) or not reference(row.get("id")) or row["id"] in seen):
            gaps.append(f"feedback-{i}")
            continue
        seen.add(row["id"])
        attempts = row.get("attempts")
        if (not isinstance(attempts, list) or not attempts or
                any(not isinstance(a, dict) or not reference(a.get("fix")) or
                    not reference(a.get("retest")) or type(a.get("passed")) is not bool
                    for a in attempts) or not attempts[-1]["passed"] or
                attempts[-1].get("candidate") != candidate):
            gaps.append(f"retest-{i}")
    return gaps
