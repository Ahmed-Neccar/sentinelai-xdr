"""Per-tenant, chronological categorical profiles over normalized event types."""
from collections import Counter, deque


class Profiles:
    def __init__(self, window=50, threshold=0.5, capacity=10000):
        if (type(window) is not int or window < 2 or type(capacity) is not int
                or capacity < 1 or not 0 < threshold <= 1):
            raise ValueError("invalid profile settings")
        self.window = window
        self.threshold = threshold
        self.capacity = capacity
        self.history = {}

    def observe(self, event):
        kind = event.get("event_type")
        if not isinstance(kind, str) or not kind.strip():
            raise ValueError("missing event_type")
        keys = [(field, event[field]) for field in ("username", "host_id")
                if isinstance(event.get(field), str) and event[field].strip()]
        if len(self.history) + sum(key not in self.history for key in keys) > self.capacity:
            raise OverflowError("profile limit")
        results = []
        for key in keys:
            baseline, recent = self.history.setdefault(key, (Counter(), deque(maxlen=self.window)))
            ready = baseline.total() == self.window
            distance = None
            if ready:
                recent.append(kind)
                if len(recent) == self.window:
                    distance = (baseline - Counter(recent)).total() / self.window
            else:
                baseline[kind] += 1
            results.append(dict(field=key[0], identity=key[1], ready=ready,
                                anomaly=ready and kind not in baseline,
                                total_variation=distance,
                                drift=distance is not None and distance >= self.threshold))
        return results
