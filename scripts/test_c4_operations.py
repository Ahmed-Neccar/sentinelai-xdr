import json
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from c4_operations import support, notices, GAPS


class Operations(unittest.TestCase):
    def test_inventory(self):
        items = json.loads(Path("scripts/c4_sbom.json").read_text())["components"]
        data = json.loads(Path("scripts/c4_compliance.json").read_text())
        self.assertEqual([x["bom-ref"] for x in items], [x["component"] for x in data["notices"]])
        self.assertTrue(data["distribution"].startswith("BLOCKED"))
        react = next(x for x in items if x["name"] == "react")
        ok, bad = notices([react, dict(react, version="invalid")], Path("frontend"))
        self.assertIn("Copyright", ok["texts"]["LICENSE"])
        self.assertEqual(bad["status"], "missing")

    def test_owners(self):
        rows = json.loads(Path("scripts/c4_compliance.json").read_text())["iso27001_2022"]
        self.assertEqual([(r["clause"], r["owner"], r["required"]) for r in rows], GAPS)
        self.assertTrue(all(o and a for _,o,a in GAPS))
        self.assertEqual({c.split(".")[0] for c,_,_ in GAPS}, set("456789A") | {"10"})
        self.assertTrue(all(r["status"] == "unverified" for r in rows))

    def test_escalation(self):
        t = datetime(2026,1,1,tzinfo=timezone.utc)
        for i,h in enumerate([1,4,24,48],1):
            def run(hours, ack=False):
                return support(t,t,t+timedelta(hours=hours),f"P{i}",ack)
            self.assertEqual(run(0)["manager"], i == 1)
            self.assertFalse(run(0)["backup_due"])
            self.assertTrue(run(h/2)["backup_due"])
            self.assertTrue(run(h)["overdue"])
            self.assertTrue(run(h)["manager"])
            self.assertFalse(run(h,True)["overdue"])
            self.assertTrue(run([24,72,720,2160][i-1],True)["manager"])
            self.assertEqual(run(0)["update_hours"], [4,12,168,336][i-1])

    def test_rotation_and_lifecycle(self):
        t = datetime(2026,1,1,tzinfo=timezone.utc)
        for day,phase in [(364,"full"),(365,"security"),(544,"security"),(545,"EOL")]:
            start = t + timedelta(days=day)
            shifts = [support(t,start,start+timedelta(hours=h),"P2") for h in (0,8,16,24)]
            self.assertEqual(shifts[0]["phase"], phase)
            self.assertEqual([x["backup"] for x in shifts[:3]], [x["primary"] for x in shifts[1:]])
        with self.assertRaises(ValueError):
            support(t,t,t.replace(tzinfo=None),"P1")
