"""Offline Linux package staging. The caller supplies a simulated service manager."""
from contextlib import contextmanager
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


@contextmanager
def staged_files(app, definition, stop, start, probe):
    """Restore managed files on failed activation. Keep runtime and spool intact."""
    paths = [app / name for name in FILES] + [definition]
    previous = {path: path.read_bytes() if path.exists() else None for path in paths}
    upgrading = previous[definition] is not None
    if upgrading:
        stop()
    activated = False
    try:
        yield
        start()
        activated = True
        if probe is not None and probe() is not True:
            raise RuntimeError("health probe failed")
    except Exception:
        if activated:
            stop()
        for path, content in previous.items():
            if content is None:
                path.unlink(missing_ok=True)
            else:
                path.write_bytes(content)
        if upgrading:
            start()
        raise


def stage(root, package, service, *, probe=None):
    app = root / "opt/sentinel-sensor"
    unit = root / "etc/systemd/system" / UNIT
    with ZipFile(package) as archive:
        data = {name: archive.read(name) for name in (*FILES, UNIT)}
    for name in FILES:
        if name.endswith(".py"):
            compile(data[name], name, "exec")

    def start():
        service("daemon-reload")
        service("enable", "--now", UNIT)

    def stop():
        if old_unit:
            service("stop", UNIT)
        else:
            service("disable", "--now", UNIT)

    old_unit = unit.exists()
    with staged_files(app, unit, stop, start, probe):
        for folder in (app / "runtime", app / "spool", unit.parent):
            folder.mkdir(parents=True, exist_ok=True, mode=0o700)
        for name in FILES:
            (app / name).write_bytes(data[name])
        unit.write_bytes(data[UNIT])


def uninstall(root, service):
    unit = root / "etc/systemd/system" / UNIT
    if unit.exists():
        service("disable", "--now", UNIT)
        unit.unlink()
        service("daemon-reload")
    for name in FILES:
        (root / "opt/sentinel-sensor" / name).unlink(missing_ok=True)
