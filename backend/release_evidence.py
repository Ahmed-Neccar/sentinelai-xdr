"""Offline completeness check for SentinelAI commercial release evidence."""

import argparse
import json
import re
import sys
from pathlib import Path
from urllib.parse import unquote_to_bytes

GATES = tuple(f"C4-{n:02}" for n in range(1, 29))
FIELDS = {"sha", "status", "pr", "evidence", "result", "risk", "reviewer"}
REPOSITORY = "Ahmed-Neccar/sentinelai-xdr"
ROOT = f"https://github.com/{REPOSITORY}/"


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


def successful_runs(runs: object, sha: str) -> set[str]:
    """Check declared Actions metadata offline. The exporter remains a trust boundary."""
    if not isinstance(runs, list | tuple):
        raise ValueError("expected an array of Actions runs")
    seen: set[int] = set()
    accepted: set[str] = set()
    for run in runs:
        identifier = run.get("id") if isinstance(run, dict) else None
        if type(identifier) is not int or identifier <= 0 or identifier in seen:
            raise ValueError("invalid or duplicate Actions run ID")
        seen.add(identifier)
        repo = run.get("repository")
        if (
            isinstance(repo, dict)
            and repo.get("full_name") == REPOSITORY
            and run.get("head_sha") == sha
            and run.get("status") == "completed"
            and run.get("conclusion") == "success"
        ):
            accepted.add(f"{ROOT}actions/runs/{identifier}")
    return accepted


def canonical_blob_path(path: str) -> bool:
    """Reject ambiguous path segments without fetching or claiming artifact validity."""
    for segment in path.split("/"):
        if not segment or re.search(r"%(?![0-9A-Fa-f]{2})", segment):
            return False
        try:
            decoded = unquote_to_bytes(segment).decode("utf-8")
        except UnicodeError:
            return False
        if (
            decoded in (".", "..")
            or "/" in decoded
            or "\\" in decoded
            or any(ord(char) < 32 or ord(char) == 127 for char in decoded)
        ):
            return False
    return True


def check(data: object, sha: str, *, runs: object = ()) -> list[str]:
    expected = matrix(sha)
    if not isinstance(data, dict) or data.keys() != expected.keys():
        raise ValueError("expected exactly C4-01 through C4-28")
    accepted = successful_runs(runs, sha)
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
        if not re.fullmatch(re.escape(ROOT) + r"pull/[1-9][0-9]*", str(row["pr"])):
            errors.append(f"{gate}: invalid PR")
        result = row["result"]
        if not isinstance(result, str) or not re.fullmatch(
            r"[1-9][0-9]* passed, 0 failed, 0 skipped", result
        ):
            errors.append(f"{gate}: incomplete result")
        path = r"(?:actions/runs/[1-9][0-9]*|(?:issues|pull)/[1-9][0-9]*#issuecomment-[1-9][0-9]*"
        path += rf"|blob/{sha}/[^\s?#]+)"
        if not re.fullmatch(re.escape(ROOT) + path, str(row["evidence"])):
            errors.append(f"{gate}: invalid evidence link")
        elif row["evidence"].startswith(f"{ROOT}blob/{sha}/") and not canonical_blob_path(
            row["evidence"][len(f"{ROOT}blob/{sha}/") :]
        ):
            errors.append(f"{gate}: invalid evidence link")
        elif row["evidence"].startswith(ROOT + "actions/runs/") and row["evidence"] not in accepted:
            errors.append(f"{gate}: missing or mismatched run")
    return sorted(errors)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("sha")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--init", action="store_true")
    mode.add_argument("--check", type=Path)
    parser.add_argument("--runs", type=Path, help="offline JSON array of Actions runs")
    args = parser.parse_args()
    try:
        if args.init:
            print(json.dumps(matrix(args.sha), indent=2))
            return 0
        data = json.loads(args.check.read_text(encoding="utf-8-sig"), object_pairs_hook=unique)
        runs = []
        if args.runs:
            runs = json.loads(args.runs.read_text(encoding="utf-8-sig"), object_pairs_hook=unique)
        errors = check(data, args.sha, runs=runs)
    except (ValueError, OSError) as exc:
        print(exc, file=sys.stderr)
        return 2
    if errors:
        print(*errors, sep="\n", file=sys.stderr)
        return 1
    print("28 records structurally complete. No runtime or release approval. Review required.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
