import json
import tempfile
import unittest
from datetime import date
from hashlib import sha256
from pathlib import Path

from scripts.pilot_evidence.register import FIELDS, blank, consistent, file_hash, read_input

REV = "a" * 40
TREE = "c" * 40


class Acceptance(unittest.TestCase):
    """Generated opaque references are only test data. They confer no signatures."""

    def setUp(self):
        private = tempfile.TemporaryDirectory()
        self.addCleanup(private.cleanup)
        self.root = Path(private.name)
        self.form = blank(REV, TREE, ["TR"])
        self.scope = {str(i): f"sample {i}" for i in range(1, 20)}
        (self.root / "original.json").write_text(json.dumps(self.scope))
        self.expected = file_hash(self.root, "original.json")

    def issues(self):
        return consistent(self.form, self.root, REV, TREE, ["TR"], self.expected)

    def populate(self):
        self.form["original_register_sha256"] = self.expected
        for row, (i, label) in zip(self.form["evidence"], self.scope.items()):
            filename = f"sample-{i}.log"
            (self.root / filename).write_text(label)
            row.update(id=i, log=filename, requirement=label, expected="2", observed="2",
                       reviewer_ref="sample", remaining_risks="local data only", passed=2, failed=0,
                       skipped=0, fixture_sha256=sha256(label.encode()).hexdigest(),
                       log_sha256=file_hash(self.root, filename), date=date.today().isoformat())
        for group in ("review", "customer", "decisions"):
            for k, v in self.form[group].items():
                if v == "":
                    self.form[group][k] = "fixture-" + k
        self.form["review"].update(inventory_complete=True, gdpr_applies=False)
        self.form["customer"]["register_complete"] = True
        self.assertEqual(self.issues(), [])

    def test_blank_holds_every_decision(self):
        issues = self.issues()
        self.assertTrue(all("decision." + key in issues for key in FIELDS))
        self.assertIn("review.independent_reviewer", issues)
        self.assertIn("customer.permission", issues)
        self.assertIn("original_register", issues)

    def test_count_alone_never_matches(self):
        self.populate()
        rows = self.form["evidence"]
        rows[2] = rows[0].copy()
        rows[3]["requirement"] = "not in original"
        rows[4]["id"] = "outside"
        self.assertEqual(self.issues(), ["record-03.id", "record-04.scope", "record-05.scope"])
        rows.pop()
        self.assertIn("row_count", self.issues())

    def test_superseded_ledger_or_revision(self):
        self.populate()
        (self.root / "original.json").write_text("{}")
        self.assertIn("original_register", self.issues())
        self.form["tree"] = "f" * 40
        self.assertEqual(self.issues(), ["revision"])

    def test_skips_missing_or_stale_logs_invalid_counts_and_dates(self):
        self.populate()
        rows = self.form["evidence"]
        for i, (key, bad) in enumerate([
            ("skipped", 1), ("failed", 1), ("passed", True), ("passed", 0),
            ("skipped", False), ("passed", None), ("failed", -1)
        ]):
            rows[i][key] = bad
        rows[7]["date"] = "2099-12-30"
        rows[8]["log"] = "../other"
        rows[9]["fixture_sha256"] = "123"
        rows[10]["candidate"] = TREE
        (self.root / "sample-12.log").write_text("different")
        (self.root / "sample-13.log").unlink()
        self.assertEqual(len(self.issues()), 13)

    def test_wrong_candidate_retest(self):
        self.populate()
        self.form["review"]["findings"] = [
            dict(id="s01", severity="high", verified=True, retested_sha=TREE,
                 fix="sample-fix", independent_retest="sample-retest")]
        self.form["customer"]["feedback"] = [dict(id="t01", attempts=[
            dict(fix="old-fix", retest="old-run", passed=True, candidate=TREE)])]
        self.assertIn("review.retest-0", self.issues())
        self.assertIn("customer.retest-0", self.issues())

    def test_duplicate_keys(self):
        path = self.root / "record.json"
        path.write_text('{"1":"first","1":"second"}')
        with self.assertRaisesRegex(ValueError, "duplicate"):
            read_input(path)

    def test_links_not_used_as_evidence(self):
        path = self.root / "alias.log"
        path.symlink_to("original.json")
        self.assertIsNone(file_hash(self.root, path.name))

    def test_placeholder_is_not_evidence(self):
        self.populate()
        for group, key in [("decisions", "package_signature"), ("review", "legal_review"),
                           ("customer", "written_acceptance")]:
            self.form[group][key] = "Pending"
        self.assertEqual(len(self.issues()), 3)
