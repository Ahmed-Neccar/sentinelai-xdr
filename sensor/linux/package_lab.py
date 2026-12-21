"""Offline Linux package staging. The caller supplies a simulated service manager."""
from pathlib import Path
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[1]
UNIT = "sentinel-sensor.service"
FILES = ("live_sensor.py", "windows_security.py", "response_actions.py", "requirements.lock")


def build(path):
    with ZipFile(path, "w") as package:
        for name in FILES:
            package.write(ROOT / name, name)
        package.writestr(UNIT, (ROOT / "linux" / UNIT).read_text(encoding="utf8").encode("utf8"))


def stage(root, package, service):
    app = root / "opt/sentinel-sensor"
    unit = root / "etc/systemd/system" / UNIT
    with ZipFile(package) as archive:
        data = {name: archive.read(name) for name in (*FILES, UNIT)}
    for name in FILES:
        if name.endswith(".py"):
            compile(data[name], name, "exec")
    if unit.exists():
        service("stop", UNIT)
    for folder in (app / "runtime", app / "spool", unit.parent):
        folder.mkdir(parents=True, exist_ok=True, mode=0o700)
    for name in FILES:
        (app / name).write_bytes(data[name])
    unit.write_bytes(data[UNIT])
    service("daemon-reload")
    service("enable", "--now", UNIT)


def uninstall(root, service):
    unit = root / "etc/systemd/system" / UNIT
    if unit.exists():
        service("disable", "--now", UNIT)
        unit.unlink()
        service("daemon-reload")
    for name in FILES:
        (root / "opt/sentinel-sensor" / name).unlink(missing_ok=True)
