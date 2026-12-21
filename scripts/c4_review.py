"""Offline evidence completeness only. Never grants external approval."""
import json
import re
import sys
from pathlib import Path


def reference(value):
    return isinstance(value, str) and bool(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{2,95}", value))


def pending(candidate, packet, markets):
    if not isinstance(candidate, str) or not re.fullmatch("[0-9a-f]{40}", candidate):
        raise ValueError("candidate SHA required")
    if not isinstance(packet, dict) or packet.get("candidate") != candidate:
        return ["candidate"]
    missing = []
    for field in ("assessment", "scope", "independent_reviewer", "inventory"):
        if not reference(packet.get(field)):
            missing.append(field)
    findings = packet.get("findings")
    if not isinstance(findings, list) or packet.get("inventory_complete") is not True:
        missing.append("findings")
    else:
        seen = set()
        for index, row in enumerate(findings):
            if not isinstance(row, dict) or not reference(row.get("id")) or row["id"] in seen:
                missing.append(f"finding-{index}")
                continue
            seen.add(row["id"])
            severity = row.get("severity")
            if severity not in ("low", "medium", "high", "critical"):
                missing.append(f"severity-{index}")
            elif severity in ("high", "critical") and (
                row.get("retested_sha") != candidate or row.get("verified") is not True
                or not all(reference(row.get(k)) for k in ("fix", "independent_retest"))
            ):
                missing.append(f"retest-{index}")
    if not markets or not set(markets) <= {"TR", "EU", "EEA"}:
        missing.append("market-review")
    fields = ["kvkk", "dpa", "privacy_notice", "processing_register", "transfers",
              "subprocessors", "rights", "deletion", "legal_review", "gdpr_scope"]
    if set(markets) & {"EU", "EEA"} or packet.get("gdpr_applies") is not False:
        fields.append("gdpr")
    if sorted(set(markets)) != packet.get("markets"):
        missing.append("market-scope")
    return missing + [key for key in fields if not reference(packet.get(key))]


if __name__ == "__main__":
    gaps = pending(sys.argv[1], json.loads(Path(sys.argv[2]).read_text("utf8")), sys.argv[3:])
    print(json.dumps({"missing": gaps, "external_review_required": True}))
    sys.exit(int(bool(gaps)))
