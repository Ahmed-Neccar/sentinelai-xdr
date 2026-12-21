"""Offline Windows JSON and timestamped firewall/syslog exports."""

import csv
import json
import re
import shlex
from ipaddress import ip_address

SOURCES = ("fortinet", "palo_alto", "pfsense", "cisco", "sysmon", "wef", "syslog")


def decode(source, record):
    if source in ("sysmon", "wef"):
        event = record["Event"]
        system = event["System"]
        provider = system["Provider"]["Name"]
        if source == "sysmon" and provider != "Microsoft-Windows-Sysmon":
            raise ValueError
        data = event.get("EventData", {})
        if not isinstance(data, dict):
            raise ValueError
        host = system["Computer"]
        channel = system["Channel"]
        number = system["EventRecordID"]
        if not all(isinstance(x, str) and x.strip() for x in (host, channel, provider)):
            raise ValueError
        if not str(number).isdigit():
            raise ValueError
        return dict(
            id=json.dumps([host, channel, number]),
            time=system["TimeCreated"]["SystemTime"],
            action=system["EventID"],
            user=data.get("User") or data.get("TargetUserName"),
        ), dict(host=host, provider=provider, channel=channel)

    line = record["message"]
    if not isinstance(line, str) or not 0 < len(line) <= 65536:
        raise ValueError
    row = dict(id=record["id"], time=record["received_at"])
    if source == "syslog":
        match = re.fullmatch(r"<(\d{1,3})>1 (\S+) (\S+) (\S+) \S+ (\S+) .+", line)
        if not match or int(match[1]) > 191:
            raise ValueError
        priority = int(match[1])
        row.update(time=match[2], action=match[5] if match[5] != "-" else match[4])
        return row, dict(
            host=match[3], application=match[4], facility=priority // 8, severity=priority % 8
        )
    if source == "fortinet":
        fields = dict(token.split("=", 1) for token in shlex.split(line) if "=" in token)
        action, src, dst = (fields[k] for k in ("action", "srcip", "dstip"))
    elif source == "palo_alto":
        fields = next(csv.reader([line]))
        if fields[3] != "TRAFFIC":
            raise ValueError
        action, src, dst = fields[30], fields[7], fields[8]
    elif source == "pfsense":
        fields = next(csv.reader([line.split("filterlog:")[-1].strip()]))
        offset = {"4": 18, "6": 15}[fields[8]]
        action, src, dst = fields[6], fields[offset], fields[offset + 1]
    else:
        match = re.search(
            r"%ASA-\d-106023: Deny \S+ src [^ :]+:([^/ ]+)/\d+ dst [^ :]+:([^/ ]+)/\d+", line
        )
        if not match:
            raise ValueError
        action, src, dst = "deny", match[1], match[2]
    row["action"] = action
    return row, dict(src_ip=str(ip_address(src)), dst_ip=str(ip_address(dst)))
