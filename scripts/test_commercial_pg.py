import unittest
from xml.etree.ElementTree import fromstring

from scripts.commercial_pg import verify_report


class RegressionReport(unittest.TestCase):
    def test_complete(self):
        verify_report(fromstring('<testsuite><testcase classname="tests.test_access.Role" name="ok"/></testsuite>'),
                      ["access.py::ok"])

    def test_incomplete(self):
        for child in ("skipped", "failure", "error"):
            with self.subTest(child=child), self.assertRaises(RuntimeError):
                verify_report(fromstring(f'<testsuite><testcase classname="test_access"><{child}/></testcase></testsuite>'),
                              ["access.py"])

    def test_missing_trace(self):
        with self.assertRaises(RuntimeError):
            verify_report(fromstring('<testsuite><testcase classname="test_flow" name="other"/></testsuite>'),
                          ["flow.py::trace"])
