"""Offline ATT&CK coverage and strict Sigma JSON (YAML-compatible JSON syntax)."""
import hashlib
import json
from copy import deepcopy

from .builtin_rules import BUILTIN_RULES

# Investigation leads only. Keep these out of alert technique attribution.
LEADS = {
    "windows_scheduled_task_deleted": ("T1053.005", "Verify prior task execution"),
    "unusual_conn_volume": ("T1046", "Check for distinct service probes"),
    "suspicious_traffic_dns": ("T1071.004", "Check for DNS command traffic"),
    "azure_network_security_rule_changed": ("T1562.007", "Verify firewall weakening"),
}


def coverage():
    for rule in deepcopy(BUILTIN_RULES):
        yield dict(rule, investigation=LEADS.get(rule["rule_id"]),
                   generic=rule["rule_id"] == "repeat_high_severity")


def unique(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate key")
    return result


def import_sigma(source):
    """Single Windows process_creation selection. AND of literal string modifiers."""
    if not isinstance(source, str) or len(source) > 32768:
        raise ValueError("expected bounded JSON text")
    try:
        doc = json.loads(source, object_pairs_hook=unique)
    except RecursionError as error:
        raise ValueError("excess nesting") from error
    if not isinstance(doc, dict) or set(doc) != {"title", "logsource", "detection"}:
        raise ValueError("expected title, logsource and detection only")
    title = doc["title"]
    if not isinstance(title, str) or not title.strip() or len(title) > 128:
        raise ValueError("invalid title")
    if doc["logsource"] != {"product": "windows", "category": "process_creation"}:
        raise ValueError("only Windows process_creation")
    det = doc["detection"]
    if (not isinstance(det, dict) or set(det) != {"selection", "condition"}
            or det["condition"] != "selection" or not isinstance(det["selection"], dict)
            or not det["selection"]):
        raise ValueError("expected one nonempty selection")
    match = {"event_type": "process.start", "attributes.source_name": "windows.security"}
    fields = {"Image": "attributes.process_name", "ParentImage": "attributes.parent_process_name"}
    for key, value in det["selection"].items():
        field, _, op = key.partition("|")
        if field not in fields or op not in ("contains", "startswith", "endswith"):
            raise ValueError("expected Image or ParentImage with contains, startswith or endswith")
        if (fields[field] in match or not isinstance(value, str) or not value.strip()
                or any(c in value for c in "*?\x00") or "\\\\" in value):
            raise ValueError("expected one literal per field")
        match[fields[field]] = {"op": op, "value": value}
    digest = hashlib.sha256(json.dumps(doc, sort_keys=True).encode()).hexdigest()
    return dict(rule_id="sigma_" + digest[:24], title=title, match=match, severity="medium",
                version=1, threshold=1, window_seconds=300, group_by=["host_id"], mitre=[])


def assess_sigma(source):
    try:
        return {"supported": True, "rule": import_sigma(source)}
    except ValueError as error:
        return {"supported": False, "reason": str(error)}
