"""Offline, in-memory analysis of tenant-tagged synthetic events."""

from collections import Counter, defaultdict, deque
from copy import deepcopy
from datetime import datetime
from math import isfinite
from time import perf_counter_ns

from app.detection.evaluate import evaluate_spec


def _time(row):
    value = row["event_time"]
    if isinstance(value, str):
        value = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if value.utcoffset() is None:
        raise ValueError("timezone required")
    return value.timestamp()


def _scope(tenant, events):
    if not isinstance(tenant, str) or not tenant.strip():
        raise ValueError("tenant required")
    return [e for e in events if e.get("tenant_id") == tenant]


def correlate(tenant, events, seconds=300):
    """One alert per user during cooldown. Input consists of candidate signals."""
    if type(seconds) is not int or seconds <= 0:
        raise ValueError("invalid window")
    queues = defaultdict(deque)
    counts = defaultdict(Counter)
    seen, alerts, last = set(), [], {}
    for row in sorted(_scope(tenant, events), key=_time):
        user, domain = row.get("username"), row.get("domain")
        if not isinstance(user, str) or not user.strip() or not row.get("id"):
            continue
        key = (domain, str(row["id"]))
        if domain not in ("identity", "endpoint", "cloud") or key in seen:
            continue
        seen.add(key)
        now = _time(row)
        queue, count = queues[user], counts[user]
        while queue and queue[0][0] < now - seconds:
            _, (old, _) = queue.popleft()
            count[old] -= 1
            if not count[old]:
                del count[old]
        queue.append((now, key))
        count[domain] += 1
        if len(count) < 3:
            continue
        if user in last and now - last[user]["time"] <= seconds:
            last[user]["signals"].append(key)
            last[user]["suppressed"] += 1
        else:
            last[user] = dict(
                tenant_id=tenant,
                username=user,
                time=now,
                signals=[k for _, k in queue],
                suppressed=0,
            )
            alerts.append(last[user])
    return alerts


class TenantRules:
    """Append-only versions for a local simulation. Mute survives rollback."""

    def __init__(self):
        self._versions = {}
        self._muted = set()
        self._stats = defaultdict(Counter)

    def publish(self, tenant, spec):
        _scope(tenant, ())
        rule = deepcopy(spec)
        if not all(rule.get(k) for k in ("rule_id", "title", "severity", "match")):
            raise ValueError("incomplete rule")
        if not isinstance(rule["match"], dict) or not rule["match"].get("event_type"):
            raise ValueError("event type required")
        for field in ("threshold", "window_seconds"):
            if type(rule.get(field)) is not int or rule[field] <= 0:
                raise ValueError(field)
        history = self._versions.setdefault((tenant, rule["rule_id"]), [])
        rule["version"] = len(history) + 1
        history.append(rule)
        return rule["version"]

    def version(self, tenant, name, number):
        history = self._versions[tenant, name]
        if type(number) is not int or not 1 <= number <= len(history):
            raise ValueError("unknown version")
        return deepcopy(history[number - 1])

    def rollback(self, tenant, name, number):
        return self.publish(tenant, self.version(tenant, name, number))

    def mute(self, tenant, name, enabled=True):
        if (tenant, name) not in self._versions:
            raise KeyError(name)
        (self._muted.add if enabled else self._muted.discard)((tenant, name))

    def preview(self, tenant, draft, events):
        scratch = TenantRules()
        scratch.publish(tenant, draft)
        return scratch.run(tenant, draft["rule_id"], events)

    def run(self, tenant, name, events):
        rule = self._versions[tenant, name][-1]
        if (tenant, name) in self._muted:
            return []
        rows = _scope(tenant, events)
        start = perf_counter_ns()
        findings = evaluate_spec(rule, rows)
        self._stats[tenant, name, rule["version"]].update(
            runs=1, events=len(rows), alerts=len(findings), elapsed_ns=perf_counter_ns() - start
        )
        for finding in findings:
            finding["tenant_id"] = tenant
        return deepcopy(findings)

    def stats(self, tenant, name, number):
        self.version(tenant, name, number)
        return dict(self._stats.get((tenant, name, number), {}))


def compare(tenant, train, test, spec, cutoff):
    """Compare rule evidence, risk threshold and Laplace-smoothed categorical Bayes."""
    train, test = _scope(tenant, train), _scope(tenant, test)
    rows = train + test
    if not test or not train or not isfinite(cutoff):
        raise ValueError("need both splits and finite cutoff")
    if any(type(r["label"]) is not bool or not r.get("id") for r in rows):
        raise ValueError("boolean labels and ids required")
    if len({str(r["id"]) for r in rows}) != len(rows) or max(map(_time, train)) >= min(
        map(_time, test)
    ):
        raise ValueError("overlapping samples")
    totals = Counter(r["label"] for r in train)
    if len(totals) != 2:
        raise ValueError("need both classes")
    fields = ("event_type", "severity")
    counts = Counter((r["label"], f, r[f]) for r in train for f in fields)
    sizes = {f: len({r[f] for r in train}) + 1 for f in fields}

    def score(row, label):
        value = totals[label]
        for field in fields:
            value *= (1 + counts[label, field, row[field]]) / (totals[label] + sizes[field])
        return value

    hits = {i for finding in evaluate_spec(spec, test) for i in finding["event_ids"]}
    result = {name: dict(tp=0, tn=0, fp=[], fn=[]) for name in ("rule", "threshold", "ml")}
    for row in test:
        if not isfinite(row["risk"]):
            raise ValueError("invalid risk")
        ident = str(row["id"])
        predictions = dict(
            rule=ident in hits,
            threshold=row["risk"] >= cutoff,
            ml=score(row, True) > score(row, False),
        )
        for name, prediction in predictions.items():
            report = result[name]
            if prediction == row["label"]:
                report["tp" if prediction else "tn"] += 1
            else:
                report["fp" if prediction else "fn"].append(ident)
    return result


def error_rates(report):
    """Return per-method rates. Absent label classes have no measurable rate."""
    result = {}
    for method, counts in report.items():
        fp, fn = len(counts["fp"]), len(counts["fn"])
        negatives, positives = counts["tn"] + fp, counts["tp"] + fn
        result[method] = {
            "false_positive_rate": fp / negatives if negatives else None,
            "false_negative_rate": fn / positives if positives else None,
        }
    return result
