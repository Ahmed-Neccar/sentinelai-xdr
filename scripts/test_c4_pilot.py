import unittest
from scripts.c4_pilot import customer_gaps, measure, rehearse


class Pilot(unittest.TestCase):
    def test_quality(self):
        labels = list(zip(["aaa","bbb","ccc","ddd","eee"], [True,True,False,False,False]))
        predictions = list(zip(dict(labels), [True,False,True,False,False]))
        self.assertEqual(measure(labels, reversed(predictions)),
                         dict(tp=1,fn=1,fp=1,tn=2,precision=.5,recall=.5,fpr=1/3))
        self.assertIsNone(measure(labels, [(k,False) for k,v in labels])["precision"])
        for bad in (predictions[:-1], predictions*2, predictions + [("zzz",1)]):
            self.assertRaises(ValueError, measure, labels, bad)

    def test_replay(self):
        report = rehearse("AI-04")
        first, second = report["runs"]
        self.assertEqual(first["metrics"], second["metrics"])
        self.assertEqual(first["metrics"]["tn"], 2)
        self.assertEqual(second["rollback"], "baseline restored")
        self.assertRaises(ValueError, rehearse, "")

    def test_customer(self):
        sha = "a"*40
        attempt = dict(candidate=sha, fix="fix1", retest="run1", passed=False)
        history = [attempt]
        packet = dict(candidate=sha, permission="sim1", scope="sim2", pilot_record="sim3",
                      feedback_register="sim4", register_complete=True, customer_signer="sim5",
                      feedback=[dict(id="item1", attempts=history)])
        self.assertEqual(customer_gaps(sha, packet), ["written_acceptance","retest-0"])
        history.append(dict(attempt, fix="fix2", retest="run2", passed=True))
        packet["written_acceptance"] = "sim6"
        self.assertEqual(customer_gaps(sha, packet), [])
        history[-1]["candidate"] = "b"*40
        del packet["permission"]
        self.assertEqual(customer_gaps(sha, packet), ["permission","retest-0"])
