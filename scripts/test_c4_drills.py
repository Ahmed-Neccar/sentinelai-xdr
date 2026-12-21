import unittest
from scripts.c4_drills import PROFILES, restore, sales_gate, soak
from scripts.c4_load import measure


class Drills(unittest.TestCase):
    def test_week(self):
        count, peak, standby, notices = soak()
        self.assertEqual((count, peak, standby), (604800, 11, 4200))
        self.assertEqual(notices, [(day*86400+t, state) for day in range(7)
            for t, state in [(600,"offline"), (610,"standby"), (1200,"primary")]])

    def test_recovery(self):
        record = restore()
        print(record)
        self.assertEqual(record["simulated_rpo_s"], 15)
        self.assertGreater(record["local_rto_s"], 0)
        with self.assertRaises(ValueError):
            restore(True)

    def test_capacity(self):
        reports = {p: measure(*v) for p,v in PROFILES.items()}
        print([(p,r["effective_eps"],r["lost"]) for p,r in reports.items()], sales_gate(reports))
        self.assertFalse(any(sales_gate(reports).values()))
        for p,r in reports.items():
            good = dict(r, run_id="fixture", cost_per_hour_usd=1, cost_receipt="fixture",
                        completed_after_window=0)
            self.assertTrue(sales_gate({p:good}, ["fixture"])[p])
            self.assertFalse(sales_gate({p:good})[p])
            for k in ("lost","cost_receipt","cost_per_hour_usd","unique"):
                incomplete = good.copy()
                del incomplete[k]
                self.assertFalse(sales_gate({p:incomplete}, ["fixture"])[p])
            self.assertFalse(sales_gate({p:dict(good,lost=1)}, ["fixture"])[p])
