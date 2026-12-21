"""Run from repo root with a full commit SHA and JSON array of evidence rows."""
import json
import re
import sys
from pathlib import Path

CHECKS = ("clean", "upgrade", "rollback", "workflow")


def validate(sha, rows):
    if not re.fullmatch("[a-f0-9]{40}", sha) or not isinstance(rows, list):
        raise ValueError("expected full SHA and row array")
    matrix = {}
    for row in rows:
        if not isinstance(row, dict) or row.get("sha") != sha:
            raise ValueError("wrong commit")
        check = row.get("check")
        status = row.get("status")
        evidence = row.get("evidence")
        if check not in CHECKS or check in matrix:
            raise ValueError("unknown or duplicate check")
        if status not in ("PASS", "FAIL", "PENDING"):
            raise ValueError("invalid status")
        if not isinstance(evidence, str) or not evidence.strip():
            raise ValueError("missing evidence reference")
        matrix[check] = status
    if set(matrix) != set(CHECKS):
        raise ValueError("incomplete matrix")
    return next((s for s in ("FAIL", "PENDING") if s in matrix.values()), "PASS")


if __name__ == "__main__":
    try:
        sha, filename = sys.argv[1:]
        result = validate(sha, json.loads(Path(filename).read_text(encoding="utf8")))
    except (ValueError, OSError) as error:
        sys.exit(str(error))
    print(result)
    sys.exit(int(result != "PASS"))
