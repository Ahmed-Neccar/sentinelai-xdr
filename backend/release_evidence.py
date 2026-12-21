"""Offline completeness check for SentinelAI commercial release evidence."""

import argparse
import json
import re
import sys
from pathlib import Path

GATES = tuple(f"C4-{n:02}" for n in range(1, 29))
FIELDS = {"sha", "status", "pr", "evidence", "result", "risk", "reviewer"}
ROOT = "https://github.com/Ahmed-Neccar/sentinelai-xdr/"


def unique(pairs: list[tuple[str, object]]) -> dict:
    out: dict = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(f"duplicate key: {key}")
        out[key] = value
    return out


def matrix(sha: str) -> dict:
    if not re.fullmatch("[0-9a-f]{40}", sha) or sha == "0" * 40:
        raise ValueError("expected a full candidate commit SHA")
    return {
        gate: dict.fromkeys(sorted(FIELDS), "") | {"sha": sha, "status": "PENDING"}
        for gate in GATES
    }


def check(data: object, sha: str) -> list[str]:
    expected = matrix(sha)
    if not isinstance(data, dict) or data.keys() != expected.keys():
        raise ValueError("expected exactly C4-01 through C4-28")
    errors = []
    for gate in GATES:
        row = data[gate]
        if not isinstance(row, dict) or row.keys() != FIELDS:
            errors.append(f"{gate}: invalid fields")
            continue
        if row["sha"] != sha:
            errors.append(f"{gate}: different candidate")
        if row["status"] != "PASS":
            status = row["status"]
            errors.append(f"{gate}: " + (status if status in ("FAIL", "PENDING") else "invalid"))
        for key in FIELDS - {"sha", "status"}:
            value = row[key]
            if not isinstance(value, str) or value.strip().lower() in (
                "",
                "-",
                "tbd",
                "pending",
                "skipped",
                "n/a",
                "unknown",
            ):
                errors.append(f"{gate}: missing {key}")
        if not re.fullmatch(re.escape(ROOT) + r"pull/[1-9]\d*", str(row["pr"])):
            errors.append(f"{gate}: invalid PR")
        path = r"(?:actions/runs/[1-9]\d*|(?:issues|pull)/[1-9]\d*#issuecomment-[1-9]\d*"
        path += rf"|blob/{sha}/[^\s?#]+)"
        if not re.fullmatch(re.escape(ROOT) + path, str(row["evidence"])):
            errors.append(f"{gate}: invalid evidence link")
    return sorted(errors)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("sha")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--init", action="store_true")
    mode.add_argument("--check", type=Path)
    args = parser.parse_args()
    try:
        if args.init:
            print(json.dumps(matrix(args.sha), indent=2))
            return 0
        data = json.loads(args.check.read_text(encoding="utf-8-sig"), object_pairs_hook=unique)
        errors = check(data, args.sha)
    except (ValueError, OSError) as exc:
        print(exc, file=sys.stderr)
        return 2
    if errors:
        print(*errors, sep="\n", file=sys.stderr)
        return 1
    print("All 28 records complete. Human verification and sign-off still required.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
