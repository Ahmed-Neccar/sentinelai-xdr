"""Offline launchd package staging under a simulated filesystem root."""
import plistlib
import re
from zipfile import ZipFile

from sensor.linux.package_lab import FILES, ROOT, staged_files

LABEL = "org.sentinelai.sensor"
PLIST = LABEL + ".plist"
HOME = "/Library/Application Support/SentinelAI"


def build(path, interface):
    if not re.fullmatch(r"[a-z]+[0-9]+", interface):
        raise ValueError("invalid interface")
    job = dict(Label=LABEL, UserName="_sentinel", RunAtLoad=True,
               KeepAlive=True, ThrottleInterval=60, Umask=0o077,
               WorkingDirectory=HOME,
               ProgramArguments=[HOME + "/venv/bin/python", HOME + "/live_sensor.py",
                                 "--interface", interface, "--duration-seconds", "0",
                                 "--credentials-file", HOME + "/runtime/credentials.json"])
    with ZipFile(path, "w") as archive:
        for name in FILES:
            archive.write(ROOT / name, name)
        archive.writestr(PLIST, plistlib.dumps(job))


def stage(root, package, launch, *, bpf=False, tcpdump=False, runtime_ready=False, probe=None):
    # runtime_ready represents provisioned interpreter, private credentials and
    # writable state owned by _sentinel. Never change host permissions here.
    if not (bpf and tcpdump and runtime_ready):
        raise PermissionError("requires BPF read access, tcpdump and private runtime")
    app = root / HOME[1:]
    job = root / "Library/LaunchDaemons" / PLIST
    with ZipFile(package) as archive:
        data = {key: archive.read(key) for key in (*FILES, PLIST)}
    for name in FILES:
        if name.endswith(".py"):
            compile(data[name], name, "exec")
    config = plistlib.loads(data[PLIST])
    if config["UserName"] != "_sentinel" or config["Label"] != LABEL:
        raise ValueError("unexpected launch identity")
    with staged_files(
        app, job, lambda: launch("bootout", LABEL), lambda: launch("bootstrap", job), probe
    ):
        for directory in (app / "runtime", app / "spool", job.parent):
            directory.mkdir(parents=True, exist_ok=True, mode=0o755 if directory == job.parent else 0o700)
        for name in FILES:
            (app / name).write_bytes(data[name])
        job.write_bytes(data[PLIST])
        job.chmod(0o644)



def uninstall(root, launch):
    job = root / "Library/LaunchDaemons" / PLIST
    if job.exists():
        launch("bootout", LABEL)
        job.unlink()
    for name in FILES:
        (root / HOME[1:] / name).unlink(missing_ok=True)
