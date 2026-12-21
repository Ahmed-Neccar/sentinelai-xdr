import unittest

from scripts.commercial_matrix import CHECKS, validate


class Matrix(unittest.TestCase):
    def setUp(self):
        self.sha = "a" * 40
        self.rows = [dict(check=c, sha=self.sha, status="PASS", evidence=c+".log")
                     for c in CHECKS]

    def test_priority(self):
        self.assertEqual(validate(self.sha, self.rows), "PASS")
        self.rows[0]["status"] = "PENDING"
        self.assertEqual(validate(self.sha, self.rows), "PENDING")
        self.rows[1]["status"] = "FAIL"
        self.assertEqual(validate(self.sha, self.rows), "FAIL")

    def test_invalid(self):
        for change in (dict(sha="b"*40), dict(status="ok"), dict(evidence=" "),
                       dict(check="unknown"), dict(evidence=None)):
            with self.subTest(change=change), self.assertRaises(ValueError):
                validate(self.sha, [self.rows[0] | change, *self.rows[1:]])

    def test_coverage(self):
        for rows in ([], self.rows[:-1], self.rows+self.rows):
            with self.assertRaises(ValueError):
                validate(self.sha, rows)
