"""Build a deterministic CycloneDX source inventory without installing dependencies."""

import json
import re
from pathlib import Path


def pins(text: str) -> dict[str, str]:
    result: dict[str, str] = {}
    for line in text.splitlines():
        value = line.strip()
        if not value or value.startswith(("#", "--hash=")):
            continue
        match = re.fullmatch(r"([\w.-]+)==([\w.+!-]+)", value.removesuffix(chr(92)).strip())
        if not match:
            raise ValueError(f"Expected an exact version for entry {len(result) + 1}")
        name = re.sub("[-_.]+", "-", match[1]).lower()
        if name in result:
            raise ValueError(f"Duplicate package {name}")
        result[name] = match[2]
    if not result:
        raise ValueError("Empty Python inventory")
    return result


def inventory(root: Path) -> dict:
    components: list[dict] = []

    def add(group: str, key: str, name: str, version: str, kind: str = "library") -> None:
        if not name or not isinstance(version, str) or not version.strip():
            raise ValueError(f"Missing component identity in {group}")
        components.append(
            {
                "type": kind,
                "bom-ref": f"{group}:{key}",
                "group": group,
                "name": name,
                "version": version,
            }
        )

    for group, source in [
        ("backend", "backend/requirements.lock"),
        ("sensor", "sensor/requirements.lock"),
        ("optional-ml", "backend/requirements-ml.txt"),
    ]:
        for name, version in pins((root / source).read_text(encoding="utf-8")).items():
            add(group, name, name, version)

    lock = json.loads((root / "frontend/package-lock.json").read_text(encoding="utf-8"))
    if lock["lockfileVersion"] != 3 or not any(lock["packages"]):
        raise ValueError("Expected populated npm lock v3")
    for path, entry in lock["packages"].items():
        if path:
            name = entry.get("name", path.rsplit("node_modules/", 1)[-1])
            add("frontend", path, name, entry["version"])

    for service in ("backend", "frontend"):
        dockerfile = (root / service / "Dockerfile").read_text(encoding="utf-8")
        images = re.findall(r"^FROM\s+(\S+)", dockerfile, re.M | re.I)
        if not images:
            raise ValueError(f"No base image in {service}")
        for number, image in enumerate(images):
            name, sep, version = image.rpartition(":")
            if not sep or "/" in version:
                raise ValueError("Expected image version")
            add(service + "-image", str(number), name, version, "container")
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "components": sorted(components, key=lambda c: c["bom-ref"]),
    }


if __name__ == "__main__":
    print(json.dumps(inventory(Path(__file__).resolve().parents[1]), indent=2))
