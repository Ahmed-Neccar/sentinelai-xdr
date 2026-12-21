import json
import unittest
from datetime import UTC, datetime, timedelta

from app.detection.catalog import assess_sigma, coverage, import_sigma
from app.detection.evaluate import evaluate_spec
from app.detection.profiles import Profiles


def event(kind, i=0, **attrs):
    return dict(
        event_type=kind,
        id=str(i + 1),
        event_time=datetime(2025, 1, 1, tzinfo=UTC) + timedelta(seconds=i),
        src_ip="192.0.2.1",
        host_id="lab",
        username="u",
        dst_port=100 + i,
        severity="high",
        attributes=attrs,
    )


def examples():
    def pair(name, positive, negative):
        cases[name] = ([positive], [negative])

    cases = {}
    for suffix, kind in zip(
        [
            "service_installed",
            "scheduled_task_created",
            "scheduled_task_changed",
            "scheduled_task_deleted",
            "audit_policy_changed",
            "security_log_cleared",
            "account_created",
            "security_group_member_added",
            "remote_interactive_logon",
        ],
        [
            "persistence.service_install",
            "persistence.scheduled_task",
            "persistence.scheduled_task_changed",
            "persistence.scheduled_task_deleted",
            "security.audit_policy_change",
            "security.log_cleared",
            "identity.account_created",
            "identity.group_member_added",
            "auth.success",
        ],
        strict=True,
    ):
        kind = kind if kind == "auth.success" else "endpoint." + kind
        pair(
            "windows_" + suffix,
            event(kind, source_name="windows.security", logon_type="10"),
            event(kind, source_name="other", logon_type="10"),
        )
    for parent in "office excel outlook powerpnt wmi wscript cscript mshta".split():
        for child in ["powershell", "cmd"] if parent == "wmi" else ["powershell"]:
            exe = {"office": "winword", "wmi": "wmiprvse"}.get(parent, parent)
            attrs = dict(source_name="windows.security", process_name=child + ".exe")
            pair(
                parent + "_spawns_" + child,
                event("process.start", parent_process_name=exe + ".exe", **attrs),
                event("process.start", parent_process_name="other.exe", **attrs),
            )
    for folder, path in dict(
        temp=r"AppData\Local\Temp", downloads="Downloads", public=r"Users\Public"
    ).items():
        pair(
            "process_from_" + folder + "_folder",
            event(
                "process.start", source_name="windows.security", process_name=rf"C:\{path}\a.exe"
            ),
            event("process.start", source_name="windows.security", process_name=r"C:\safe\a.exe"),
        )
    for name, service, action in [
        ("iam_credential_or_policy_change", "iam", "CreateAccessKey"),
        ("cloudtrail_logging_tampered", "cloudtrail", "StopLogging"),
    ]:
        pair(
            "aws_" + name,
            *(
                event(
                    "cloud.aws.cloudtrail",
                    account_id="lab",
                    service=service + ".amazonaws.com",
                    action=action,
                    cloud_status=s,
                )
                for s in ("success", "failure")
            ),
        )
    for name, action in [
        ("role_assignment_change", "Authorization/roleAssignments/write"),
        ("diagnostic_logging_deleted", "Insights/diagnosticSettings/delete"),
        ("network_security_rule_changed", "Network/networkSecurityGroups/securityRules/write"),
    ]:
        pair(
            "azure_" + name,
            *(
                event(
                    "cloud.azure.activity",
                    subscription_id="lab",
                    action="Microsoft." + action,
                    outcome=s,
                )
                for s in ("success", "failure")
            ),
        )
    pair(
        "entra_high_risk_signin",
        *(
            event("auth.success", source_name="microsoft.entra.signin", risk_level=s)
            for s in ("high", "low")
        ),
    )
    for name, count in dict(
        auth_bruteforce=8,
        auth_bruteforce_username=10,
        auth_bruteforce_username_slow=10,
        password_spray=6,
        password_spray_slow=8,
        suspicious_login_pattern=4,
        port_scan_like=12,
        port_scan_slow=40,
        unusual_conn_volume=40,
        suspicious_traffic_dns=30,
        repeat_high_severity=5,
    ).items():
        kind = "net.conn" if name.startswith(("port", "unusual")) else "auth.failure"
        if name == "suspicious_traffic_dns":
            kind = "dns.query"
        rows = [event(kind, i) for i in range(count)]
        if name.startswith("password"):
            for i, row in enumerate(rows):
                row["username"] = f"user{i}"
        if name == "suspicious_login_pattern":
            rows[-1]["event_type"] = "auth.success"
        cases[name] = rows, rows[:-1]
    return cases


class Commercial(unittest.TestCase):
    def test_catalog(self):
        cases = examples()
        for rule in coverage():
            with self.subTest(rule=rule["rule_id"]):
                pos, neg = cases.pop(rule["rule_id"])
                self.assertTrue(rule.get("mitre") or rule["investigation"] or rule["generic"])
                self.assertTrue(evaluate_spec(rule, pos))
                self.assertFalse(evaluate_spec(rule, neg))
        self.assertFalse(cases)

    def test_sigma(self):
        doc = dict(
            title="test",
            logsource=dict(product="windows", category="process_creation"),
            detection=dict(
                selection={"Image|endswith": "A.exe", "ParentImage|startswith": "b"},
                condition="selection",
            ),
        )
        raw = json.dumps(doc)
        rule = import_sigma(raw)
        self.assertTrue(assess_sigma(raw)["supported"])
        for parent in ("B.exe", "c.exe"):
            row = event(
                "process.start",
                process_name="a.exe",
                parent_process_name=parent,
                source_name="windows.security",
            )
            self.assertEqual(bool(evaluate_spec(rule, [row])), parent == "B.exe")
        for bad in (
            "{",
            "null",
            raw.replace("endswith", "regex"),
            raw.replace("windows", "linux"),
            raw.replace("A.exe", "*"),
            raw.replace("A.exe", " "),
            raw.replace('"A.exe"', "[]"),
            raw.replace('"selection"}', '"all"}'),
            '{"title":"x",' + raw[1:],
            raw.replace("ParentImage", "Image"),
        ):
            with self.assertRaises(ValueError, msg=bad):
                import_sigma(bad)
            self.assertFalse(assess_sigma(bad)["supported"])

    def test_profiles(self):
        p = Profiles(4, 0.5, 3)
        for _i in range(8):
            rows = p.observe(event("a"))
        self.assertEqual(rows[0]["total_variation"], 0)
        user, device = p.observe(dict(event("b"), host_id="new"))
        self.assertTrue(user["anomaly"])
        self.assertFalse(user["drift"])
        self.assertFalse(device["ready"])
        user, device = p.observe(event("b"))
        self.assertTrue(user["drift"])
        self.assertTrue(device["anomaly"])
        self.assertFalse(device["drift"])
        with self.assertRaises(OverflowError):
            p.observe(dict(event("a"), username="new"))
        for _i in range(4):
            self.assertFalse(p.observe(event("a"))[0]["anomaly"])
        self.assertFalse(p.observe(event("a"))[0]["drift"])


if __name__ == "__main__":
    unittest.main()
