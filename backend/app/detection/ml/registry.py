"""Local shadow registry. Callers supply authenticated human actors and scoped samples.

One SQLite connection per operator. Rows are immutable and each entity has one
review per source. Period numbers are chronological, supplied by the collector.
"""

import hashlib
import json

from app.detection.ml.candidate import fit_candidate, predict
from app.detection.ml.features import FEATURE_NAMES, FEATURE_VERSION


class Registry:
    def __init__(self, db, organization, source):
        if not organization or source not in ("synthetic", "real"):
            raise ValueError
        self.db = db
        self.scope = json.dumps([str(organization), source])
        db.executescript("""
            CREATE TABLE IF NOT EXISTS feedback(
              scope TEXT, entity TEXT, period INTEGER, counts TEXT, label INTEGER,
              analyst TEXT, PRIMARY KEY(scope,entity));
            CREATE TABLE IF NOT EXISTS versions(
              id INTEGER PRIMARY KEY, scope TEXT, payload TEXT, digest TEXT,
              requester TEXT, reviewer TEXT, created TEXT DEFAULT CURRENT_TIMESTAMP);
            CREATE TABLE IF NOT EXISTS history(
              id INTEGER PRIMARY KEY, scope TEXT, version INTEGER, previous INTEGER,
              action TEXT, operator TEXT, created TEXT DEFAULT CURRENT_TIMESTAMP);
        """)

    def _check(self, actor, admin=False):
        roles = ("administrator",) if admin else ("analyst", "administrator")
        if (
            actor.role not in roles
            or actor.human is not True
            or not actor.id
            or str(actor.organization_id) != json.loads(self.scope)[0]
        ):
            raise PermissionError
        return str(actor.id)

    def feedback(self, actor, *, source, entity, period, vector, malicious):
        analyst = self._check(actor)
        if (
            source != json.loads(self.scope)[1]
            or not entity
            or type(period) is not int
            or type(malicious) is not bool
        ):
            raise ValueError
        predict(0, vector)
        with self.db:
            self.db.execute(
                "INSERT INTO feedback VALUES(?,?,?,?,?,?)",
                (self.scope, str(entity), period, json.dumps(vector), malicious, analyst),
            )

    def retrain(self, requester, reviewer, cutoff):
        author = self._check(requester)
        approver = self._check(reviewer, True)
        if author == approver:
            raise PermissionError
        rows = self.db.execute(
            "SELECT period, counts, label, analyst FROM feedback "
            "WHERE scope=? ORDER BY period,entity",
            (self.scope,),
        ).fetchall()
        if any(row[3] == approver for row in rows):
            raise PermissionError
        train = [(json.loads(x), y) for t, x, y, _ in rows if t <= cutoff]
        validation = [(json.loads(x), y) for t, x, y, _ in rows if t > cutoff]
        if len(train) < 10 or len(validation) < 10 or {y for _, y in validation} != {0, 1}:
            raise ValueError("Insufficient training or validation evidence")
        reference = [x for x, _ in train]
        tree = fit_candidate(reference, [y for _, y in train])
        hits = [(predict(tree, x), y) for x, y in validation]
        tp = sum(p * y for p, y in hits)
        fp = sum(p for p, y in hits if not y)
        f1 = 2 * tp / sum(p + y for p, y in hits)
        fpr = fp / sum(not y for _, y in hits)
        payload = json.dumps(
            dict(
                schema=FEATURE_VERSION,
                tree=tree,
                reference=reference,
                cutoff=cutoff,
                validation=len(hits),
                f1=f1,
                fpr=fpr,
                eligible=f1 >= 0.5 and fpr <= 0.05,
                production_approved=False,
            )
        )
        digest = hashlib.sha256(payload.encode()).hexdigest()
        with self.db:
            return self.db.execute(
                "INSERT INTO versions(scope,payload,digest,requester,reviewer) VALUES(?,?,?,?,?)",
                (self.scope, payload, digest, author, approver),
            ).lastrowid

    def version(self, version):
        row = self.db.execute(
            "SELECT payload,digest FROM versions WHERE scope=? AND id=?", (self.scope, version)
        ).fetchone()
        if not row or hashlib.sha256(row[0].encode()).hexdigest() != row[1]:
            raise ValueError("Unknown or damaged version")
        data = json.loads(row[0])
        if data["schema"] != FEATURE_VERSION:
            raise ValueError("Incompatible features")
        return data

    def current(self):
        row = self.db.execute(
            "SELECT version FROM history WHERE scope=? ORDER BY id DESC LIMIT 1", (self.scope,)
        ).fetchone()
        return row[0] if row else None

    def select_shadow(self, actor, version=None):
        operator = self._check(actor, True)
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            previous = self.current()
            action = "select"
            if version is None:
                action = "rollback"
                row = self.db.execute(
                    "SELECT previous FROM history WHERE scope=? ORDER BY id DESC LIMIT 1",
                    (self.scope,),
                ).fetchone()
                if not row or row[0] is None:
                    raise ValueError("No earlier version")
                version = row[0]
            if version == previous or not self.version(version)["eligible"]:
                raise ValueError("Ineligible version")
            self.db.execute(
                "INSERT INTO history(scope,version,previous,action,operator) VALUES(?,?,?,?,?)",
                (self.scope, version, previous, action, operator),
            )

    def score(self, actor, vectors):
        from scipy.stats import ks_2samp

        self._check(actor)
        version = self.current()
        data = self.version(version)
        predictions = [predict(data["tree"], x) for x in vectors]
        drift = None
        if len(predictions) >= 10:
            drift = [
                name
                for name, ref, live in zip(
                    FEATURE_NAMES,
                    zip(*data["reference"], strict=False),
                    zip(*vectors, strict=False),
                    strict=True,
                )
                if ks_2samp(ref, live).statistic >= 0.25
            ]
        return dict(version=version, predictions=predictions, drift=drift)
