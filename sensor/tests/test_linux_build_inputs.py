"""Static supply-chain contract; never builds or runs a sensor."""

import re
from pathlib import Path

SENSOR = Path(__file__).resolve().parents[1]


def test_linux_image_and_os_archives_are_pinned():
    dockerfile = (SENSOR / "linux" / "Dockerfile").read_text(encoding="utf-8")
    assert re.search(
        r"^FROM docker\.io/library/python:3\.12-slim-trixie@sha256:[a-f0-9]{64}$",
        dockerfile,
        re.MULTILINE,
    )
    dates = re.findall(
        r"https://snapshot\.debian\.org/archive/(?:debian|debian-security)/(\d{8}T\d{6}Z)/",
        dockerfile,
    )
    assert len(dates) == 2 and len(set(dates)) == 1
    assert "Suites: trixie trixie-updates" in dockerfile
    assert "Suites: trixie-security" in dockerfile
    assert dockerfile.count("Signed-By: /usr/share/keyrings/debian-archive-keyring.gpg") == 2
    assert dockerfile.count("Check-Valid-Until: no") == 2
    assert not re.search(r"trusted=yes|allow-unauthenticated|AllowInsecureRepositories", dockerfile, re.I)
    assert "apt-get install -y --no-install-recommends tcpdump" in dockerfile


def test_sensor_lock_contains_only_exact_hashed_releases():
    lock = (SENSOR / "requirements.lock").read_text(encoding="utf-8")
    direct = (SENSOR / "requirements.txt").read_text(encoding="utf-8")
    entries = {}
    for block in lock.split("\n\n"):
        if not block.strip() or block.lstrip().startswith("#"):
            continue
        normalized = block.replace("\\\n", " ")
        match = re.fullmatch(
            r"([\w.-]+)==([^\s]+)((?:\s+--hash=sha256:[a-f0-9]{64})+)\s*",
            normalized,
        )
        assert match, block
        name, version, hashes = match.groups()
        assert name.lower() not in entries
        assert len(hashes.split()) == len(set(hashes.split()))
        entries[name.lower()] = version
    assert len(entries) >= 11
    for name, version in re.findall(r"^([\w.-]+)==([^\s]+)$", direct, re.MULTILINE):
        assert entries[name.lower()] == version


def test_linux_build_requires_hashed_binary_wheels():
    dockerfile = (SENSOR / "linux" / "Dockerfile").read_text(encoding="utf-8")
    install = next(line for line in dockerfile.splitlines() if line.startswith("RUN pip install "))
    assert "--index-url https://pypi.org/simple" in install
    assert "--only-binary=:all:" in install
    assert "--require-hashes" in install
    assert "-r requirements.lock" in install
