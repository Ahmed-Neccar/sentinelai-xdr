import json
import unittest

from app.connectors.audit_export import ADAPTERS, AuditExport

T = "2026-01-01T00:00:00Z"
CASES = {
    "active_directory": (
        {"Events": [dict(EventRecordID=1, EventID=4625, TimeCreated=T, TargetUserName="demo")]},
        "4625",
    ),
    "entra_signin": (
        {
            "value": [
                dict(id="e", createdDateTime=T, appDisplayName="Portal", userPrincipalName="demo")
            ]
        },
        "Portal",
    ),
    "okta": (
        [
            dict(
                uuid="o",
                published=T,
                eventType="user.session.start",
                actor=dict(alternateId="demo"),
            )
        ],
        "user.session.start",
    ),
    "aws_cloudtrail": (
        {
            "Records": [
                dict(
                    eventID="a", eventTime=T, eventName="ListBuckets", userIdentity=dict(arn="demo")
                )
            ]
        },
        "ListBuckets",
    ),
    "azure_activity": (
        {
            "value": [
                dict(
                    eventDataId="az",
                    eventTimestamp=T,
                    caller="demo",
                    operationName=dict(value="read"),
                )
            ]
        },
        "read",
    ),
    "gcp_audit": (
        {
            "entries": [
                dict(
                    insertId="g",
                    timestamp=T,
                    protoPayload=dict(
                        methodName="get", authenticationInfo=dict(principalEmail="demo")
                    ),
                )
            ]
        },
        "get",
    ),
}


def reader(name="okta"):
    return AuditExport(name, "lab", [ADAPTERS[name].scope])


class AuditTest(unittest.TestCase):
    def test_providers(self):
        for name, (data, action) in CASES.items():
            with self.subTest(name=name):
                source = reader(name)
                self.assertTrue(source.test_connection(data))
                events, checkpoint, more = source.read(data)
                self.assertFalse(more)
                self.assertEqual(events[0]["action"], action)
                self.assertEqual(events[0]["actor"], "demo")
                self.assertEqual(source.read(data, json.loads(json.dumps(checkpoint)))[0], [])
                self.assertEqual(source.read(data)[0], events)
                self.assertFalse(source.test_connection({}))
                self.assertEqual(source.health, "error")
                for scopes in ([], [ADAPTERS[name].scope, "write"]):
                    with self.assertRaises(PermissionError):
                        AuditExport(name, "lab", scopes)

    def test_identity_and_office_exports_resume_after_invalid_record(self):
        providers = (
            "active_directory", "entra_signin", "okta", "microsoft_365", "google_workspace"
        )
        for name in providers:
            with self.subTest(provider=name):
                source = reader(name)
                data = json.loads(json.dumps(CASES[name][0]))
                spec = ADAPTERS[name]
                rows = data[spec.envelope] if spec.envelope else data
                rows.append({})
                first, checkpoint, more = source.read(data, limit=1)
                self.assertTrue(more)
                resumed = reader(name)
                with self.assertRaises(ValueError):
                    resumed.read(data, checkpoint)
                self.assertEqual(resumed.health, "error")
                rows[1] = json.loads(json.dumps(rows[0]))
                if name == "google_workspace":
                    rows[1]["id"]["uniqueQualifier"] = "99"
                else:
                    rows[1][spec.identifier] = "99"
                second, end, more = resumed.read(data, checkpoint)
                self.assertFalse(more)
                self.assertEqual(resumed.health, "healthy")
                self.assertNotEqual(first[0]["dedup_key"], second[0]["dedup_key"])
                self.assertEqual(resumed.read(data, end)[0], [])

    def test_lookup_events(self):
        row = CASES["aws_cloudtrail"][0]["Records"][0]
        data = {"Events": [{"CloudTrailEvent": json.dumps(row)}]}
        self.assertEqual(reader("aws_cloudtrail").read(data)[0][0]["action"], "ListBuckets")

    def test_restart_and_recovery(self):
        first = CASES["okta"][0][0]
        rows = [first, {"bad": "private"}]
        _, cursor, more = reader().read(rows, limit=1)
        self.assertTrue(more)
        source = reader()
        with self.assertRaisesRegex(ValueError, "^Invalid audit export or checkpoint$"):
            source.read(rows, cursor)
        self.assertEqual(source.health, "error")
        rows[1] = dict(first, uuid="second")
        self.assertEqual(source.read(rows, cursor)[0], source.read(rows)[0][1:])
        self.assertEqual(source.health, "healthy")
        for changed in ([], rows[::-1]):
            with self.assertRaises(ValueError):
                source.read(changed, cursor)
        with self.assertRaises(ValueError):
            AuditExport("okta", "other", ["okta.logs.read"]).read(rows, cursor)

    def test_existing_pollers_offline(self):
        import runpy
        import sys
        from datetime import datetime
        from unittest.mock import MagicMock, patch

        modules = {name: MagicMock() for name in ("httpx", "boto3", "botocore", "botocore.config")}
        now = datetime.fromisoformat(T)
        with patch.dict(sys.modules, modules):
            # Execute against the doubles even if another test already imported this module.
            # patch.dict restores the original module when this scope ends.
            sys.modules.pop("app.connectors.cloud", None)
            poll = runpy.run_module("app.connectors.cloud")["poll_cloud_events"]
            aws = modules["boto3"].Session.return_value.client.return_value
            row = CASES["aws_cloudtrail"][0]["Records"][0]
            aws.lookup_events.return_value = {"Events": [{"CloudTrailEvent": json.dumps(row)}]}
            keys = {"access_key_id": "demo", "secret_access_key": "demo"}
            self.assertEqual(poll("aws_cloudtrail", {}, keys, now, now), ([row], now, False))
            client = modules["httpx"].Client.return_value.__enter__.return_value
            response = client.request.return_value
            response.status_code = 200
            config = dict(tenant_id="demo", client_id="demo", subscription_id="demo")
            for name in ("azure_activity", "entra_signin"):
                data = CASES[name][0]
                response.json.side_effect = [{"access_token": "demo"}, data]
                result = poll(name, config, {"client_secret": "demo"}, now, now)
                self.assertEqual(result, (data["value"], now, False))
                self.assertEqual(client.request.call_args.args[0], "GET")


CASES.update(
    {
        "microsoft_365": (
            [dict(Id="1", CreationTime=T[:-1], Operation="MailItemsAccessed", UserId="demo")],
            "MailItemsAccessed",
        ),
        "google_workspace": (
            dict(
                items=[
                    dict(
                        id=dict(uniqueQualifier="2", time=T, applicationName="login"),
                        actor=dict(email="demo"),
                        events=[dict(name="login_success"), dict(name="challenge")],
                    )
                ]
            ),
            "login_success, challenge",
        ),
        "microsoft_defender": (
            dict(value=[dict(id="3", createdDateTime=T, title="Alert", userPrincipalName="demo")]),
            "Alert",
        ),
    }
)


class PassiveTests(unittest.TestCase):
    def test_firewalls(self):
        src, dst = "192.0.2.1", "198.51.100.2"
        lines = {
            "fortinet": f'action=deny srcip={src} dstip={dst} msg="test event"',
            "palo_alto": f"1,time,serial,TRAFFIC,end,0,time,{src},{dst},"
            + "0,0,rule,user,,web,vsys1,in,out,e1,e2,log,0,1,1,123,80,0,0,0,tcp,deny,60",
            "pfsense": f"filterlog: 1,,,2,em0,match,block,in,4,0,,64,1,0,DF,6,tcp,60,{src},{dst}",
            "cisco": f"%ASA-4-106023: Deny tcp src outside:{src}/123 dst inside:{dst}/80",
        }
        for name, line in lines.items():
            with self.subTest(name=name):
                source = reader(name)
                row = dict(id=1, received_at=T, message=line)
                event = source.read([row])[0][0]
                self.assertEqual((event["src_ip"], event["dst_ip"]), (src, dst))
                self.assertEqual(event["action"], "block" if name == "pfsense" else "deny")
                self.assertFalse(
                    source.test_connection([dict(row, message=line.replace(src, "bad"))])
                )

    def test_windows(self):
        system = dict(
            Provider=dict(Name="Microsoft-Windows-Sysmon"),
            Computer="lab",
            Channel="Sysmon",
            EventRecordID=7,
            EventID=1,
            TimeCreated=dict(SystemTime=T),
        )
        rows = [
            dict(Event=dict(System=dict(system, Computer=h), EventData=dict(User="demo")))
            for h in ("a", "b")
        ]
        for name in ("sysmon", "wef"):
            a, b = reader(name).read(rows)[0]
            self.assertNotEqual(a["dedup_key"], b["dedup_key"])
            self.assertEqual((a["actor"], a["action"]), ("demo", "1"))
        system["Provider"]["Name"] = "Security"
        self.assertFalse(reader("sysmon").test_connection(rows))
        self.assertTrue(reader("wef").test_connection(rows))

    def test_syslog(self):
        row = dict(id=1, received_at=T, message=f"<34>1 {T} lab app 12 ID47 - message")
        event = reader("syslog").read([row])[0][0]
        self.assertEqual((event["facility"], event["severity"], event["action"]), (4, 2, "ID47"))
        self.assertFalse(
            reader("syslog").test_connection([dict(row, message="<192>" + row["message"][4:])])
        )
