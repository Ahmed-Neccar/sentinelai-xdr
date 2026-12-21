"""Offline commercial readiness report and support rehearsal."""
import json
from importlib import metadata
from datetime import timedelta
from pathlib import Path

GAPS = [
    ("4", "Management", "Approve ISMS scope, parties and contractual obligations"),
    ("5", "Management", "Sign policy and appoint accountable deputies"),
    ("6", "Security", "Approve risk register, treatment plan, applicability statement and objectives"),
    ("7", "HR", "Record competency drills and controlled document revisions"),
    ("8", "Operations", "Verify treatment execution and supplier change records"),
    ("9.1", "Security", "Collect monitoring and SLA measurements"),
    ("9.2", "Independent auditor", "Conduct internal audit and record findings"),
    ("9.3", "Management", "Minute management review and resource decisions"),
    ("10", "Quality", "Track corrective actions through effectiveness review"),
    ("A.5", "Legal", "Resolve supplier licence gaps and incident obligations"),
    ("A.6", "HR", "Sample onboarding, awareness and departure records"),
    ("A.7", "Facilities", "Obtain physical access and hosting evidence"),
    ("A.8", "Operations", "Validate restore and paging beyond local drills per docs/OPERATIONS.md"),
]


def notices(components, packages):
    lock = json.loads((packages / "package-lock.json").read_text())["packages"]
    for item in components:
        key = item["bom-ref"].split("#")[0]
        row = lock.get(key, {})
        label = "UNKNOWN"
        files = {}
        if item["purl"].startswith("pkg:pypi/"):
            try:
                dist = metadata.distribution(item["name"])
            except metadata.PackageNotFoundError:
                dist = None
            if dist and dist.version == item["version"]:
                label = dist.metadata.get("License-Expression") or dist.metadata.get("License") or label
                for entry in dist.files or ():
                    if entry.name.lower().startswith(("licen", "notice", "copying")) and ".." not in entry.parts:
                        source = Path(dist.locate_file(entry))
                        if source.is_file() and source.resolve().is_relative_to(Path(dist.locate_file("")).resolve()):
                            files[str(entry)] = source.read_text(encoding="utf8", errors="replace")
        if key.startswith("node_modules/") and row.get("version") == item["version"]:
            label = row.get("license") or label
            folder = (packages / key).resolve()
            if folder.is_relative_to((packages / "node_modules").resolve()) and folder.is_dir():
                manifest = folder / "package.json"
                meta = json.loads(manifest.read_text(encoding="utf8")) if manifest.exists() else {}
                if (meta.get("name"), meta.get("version")) == (item["name"], item["version"]):
                    label = meta.get("license") or label
                    for path in sorted(folder.iterdir()):
                        if path.name.lower().startswith(("license", "licence", "notice", "copying")) and path.is_file() and not path.is_symlink():
                            files[path.name] = path.read_text(encoding="utf8", errors="replace")
        yield dict(component=item["bom-ref"], license=label, texts=files,
                   status="review" if label != "UNKNOWN" and any(
                       Path(k).name.lower().startswith(("licen", "copying")) and v.strip()
                       for k, v in files.items()) else "missing")


def support(ga, opened, now, priority, acknowledged=False):
    if any(t.utcoffset() != timedelta(0) for t in (ga, opened, now)) or now < opened or opened < ga:
        raise ValueError("Use ordered UTC timestamps")
    age = (opened - ga).days
    phase = "full" if age < 365 else "security" if age < 545 else "EOL"
    reply, target, update = {"P1": (1,24,4), "P2": (4,72,12),
                             "P3": (24,720,168), "P4": (48,2160,336)}[priority]
    shift = ((now.toordinal() * 3 + now.hour // 8) % 3)
    elapsed = (now - opened).total_seconds() / 3600
    return dict(phase=phase, primary="ABC"[shift], backup="BCA"[shift],
                reply=opened + timedelta(hours=reply), target=opened + timedelta(hours=target),
                update_hours=update, overdue=not acknowledged and elapsed >= reply,
                backup_due=not acknowledged and elapsed >= reply / 2,
                manager=priority == "P1" or (not acknowledged and elapsed >= reply) or elapsed >= target)


if __name__ == "__main__":
    root = Path("scripts")
    items = json.loads((root / "c4_sbom.json").read_text())["components"]
    rows = list(notices(items, Path("frontend")))
    report = dict(distribution="BLOCKED pending commercial rights and third-party legal clearance",
                  notices=rows, iso27001_2022=[dict(clause=c, owner=o, required=a, status="unverified")
                                              for c,o,a in GAPS])
    (root / "c4_compliance.json").write_text(json.dumps(report, indent=2), encoding="utf8")
    print(len(rows), "components,", sum(r["status"] == "missing" for r in rows), "missing")
