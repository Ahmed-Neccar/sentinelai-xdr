"""Private, offline evidence consistency check. A clean result is never a release decision."""
import argparse
import hashlib
import json
import re
from datetime import date
from pathlib import Path

from scripts.c4_pilot import customer_gaps
from scripts.c4_review import pending, reference

FIELDS = ("independent_security_report", "human_retests", "rights_chain", "notices_review",
          "package_signature", "independent_trust", "installer_removal", "windows_interactive",
          "scheduled_task", "recovery_record", "key_custody", "deletion_record",
          "support_roster", "p1_drill", "p3_drill", "training_tr", "training_en", "pilot_exit")
RESERVED = {"none", "n/a", "na", "tbd", "missing", "pending", "unknown", "todo", "hold"}


def valid_text(x):
    return isinstance(x, str) and x.strip().lower() not in RESERVED and bool(x.strip())


def valid_hash(x, length=64):
    return isinstance(x, str) and re.fullmatch("[0-9a-f]{" + str(length) + "}", x) and x != "0" * length


def blank(candidate, tree, markets):
    # The original register and IDs belong to the owner. Never infer them from current tests.
    security = dict(candidate=candidate, inventory_complete=False, findings=[], markets=markets,
                    gdpr_applies=None)
    for key in ("assessment", "scope", "independent_reviewer", "inventory", "kvkk", "dpa",
                "privacy_notice", "processing_register", "transfers", "subprocessors", "rights",
                "deletion", "legal_review", "gdpr_scope", "gdpr"):
        security[key] = ""
    customer = dict(candidate=candidate, permission="", scope="", pilot_record="",
                    feedback_register="", register_complete=False, feedback=[],
                    written_acceptance="", customer_signer="")
    return dict(candidate=candidate, tree=tree, original_register_sha256="",
                evidence=[dict(id="", requirement="", candidate=candidate, tree=tree,
                               fixture_sha256="", log="", log_sha256="", reviewer_ref="",
                               date="", expected="", observed="", remaining_risks="",
                               passed=None, failed=None, skipped=None) for _ in range(19)],
                review=security, customer=customer, decisions=dict.fromkeys(FIELDS, ""))


def file_hash(folder, name):
    # Only opaque filenames in the designated private input directory.
    if not reference(name):
        return None
    path = folder / name
    if path.is_symlink() or not path.is_file() or not path.stat().st_size:
        return None
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def consistent(packet, folder, candidate, tree, markets, expected_register):
    missing = []
    if (not isinstance(packet, dict) or packet.get("candidate") != candidate
            or packet.get("tree") != tree or not valid_hash(candidate, 40) or not valid_hash(tree, 40)):
        return ["revision"]
    if (not valid_hash(expected_register) or packet.get("original_register_sha256") != expected_register
            or file_hash(folder, "original.json") != expected_register):
        missing.append("original_register")
    else:
        # Original IDs and descriptions must be provided together, not guessed from their count.
        original = read_input(folder / "original.json")
        if (not isinstance(original, dict) or len(original) != 19 or
                not all(valid_text(k) and valid_text(v) for k, v in original.items())):
            missing.append("original_register")
    records = packet.get("evidence")
    if not isinstance(records, list) or len(records) != 19:
        missing.append("row_count")
    else:
        seen = set()
        for index, row in enumerate(records, 1):
            tag = f"record-{index:02}"
            if not isinstance(row, dict):
                missing.append(tag)
                continue
            key = row.get("id")
            if not valid_text(key) or key in seen:
                missing.append(tag + ".id")
            else:
                seen.add(key)
                if "original_register" not in missing and (
                    key not in original or row.get("requirement") != original.get(key)
                ):
                    missing.append(tag + ".scope")
            if row.get("candidate") != candidate or row.get("tree") != tree:
                missing.append(tag + ".revision")
            if any(not valid_text(row.get(k)) for k in
                   ("requirement", "expected", "observed", "remaining_risks", "reviewer_ref")):
                missing.append(tag + ".detail")
            if not valid_hash(row.get("fixture_sha256")):
                missing.append(tag + ".fixture")
            if (not valid_hash(row.get("log_sha256")) or
                    file_hash(folder, row.get("log")) != row["log_sha256"]):
                missing.append(tag + ".log")
            try:
                stamp = date.fromisoformat(row.get("date"))
                if stamp > date.today():
                    missing.append(tag + ".date")
            except (TypeError, ValueError):
                missing.append(tag + ".date")
            counts = [row.get(k) for k in ("passed", "failed", "skipped")]
            if any(type(n) is not int for n in counts) or counts[0] < 1 or counts[1:] != [0, 0]:
                missing.append(tag + ".results")
    approvals = packet.get("decisions")
    for key in FIELDS:
        if not isinstance(approvals, dict) or not valid_text(approvals.get(key)) or not reference(approvals[key]):
            missing.append("decision." + key)
    review, customer = packet.get("review"), packet.get("customer")
    if not isinstance(review, dict) or not isinstance(customer, dict):
        missing.append("external_records")
    else:
        missing.extend("review." + g for g in pending(candidate, review, markets))
        missing.extend("customer." + g for g in customer_gaps(candidate, customer))
        for name, group in (("review", review), ("customer", customer)):
            for k, v in group.items():
                if isinstance(v, str) and v.strip().lower() in RESERVED:
                    missing.append(name + "." + k)
        if type(review.get("gdpr_applies")) is not bool:
            missing.append("review.market_decision")
    return missing


def unique(items):
    result = {}
    for k, value in items:
        if k in result:
            raise ValueError("duplicate field")
        result[k] = value
    return result


def read_input(path):
    return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("init", "check"))
    parser.add_argument("directory", type=Path)
    parser.add_argument("candidate")
    parser.add_argument("tree")
    parser.add_argument("markets", nargs="+")
    parser.add_argument("--register-sha256")
    args = parser.parse_args()
    root = args.directory.resolve()
    if root.is_relative_to(Path(__file__).resolve().parents[2]):
        parser.error("Keep the register outside the source checkout")
    if not valid_hash(args.candidate, 40) or not valid_hash(args.tree, 40):
        parser.error("Expected full Git revision and tree")
    markets = sorted(set(args.markets))
    path = root / "review.json"
    if args.mode == "init":
        root.mkdir(mode=0o700)
        with path.open("x", encoding="utf-8") as f:
            json.dump(blank(args.candidate, args.tree, markets), f, indent=2)
        print("Created blank private form. No approvals. HOLD")
        return 0
    if path.is_symlink() or not path.is_file():
        parser.error("Missing private review packet")
    gaps = consistent(read_input(path), root, args.candidate, args.tree, markets, args.register_sha256)
    print(json.dumps(dict(decision="HOLD", independent_approval_required=True, missing=gaps)))
    return int(bool(gaps))


if __name__ == "__main__":
    raise SystemExit(main())
