"""Reconcile existing notice gaps against exact publisher archives, without installing packages.

Never extract archives to disk, import package code or change the checked-in legal record.
The public receipt contains metadata and digests only. Keep the text draft private.
"""
import argparse
import base64
import hashlib
import io
import json
import re
import tarfile
import zipfile
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from email.parser import BytesParser
from email.policy import default
from pathlib import Path, PurePosixPath
from urllib.parse import urlparse
from urllib.request import HTTPRedirectHandler, build_opener

ROOT = Path(__file__).resolve().parents[2]
MAX_FILE = 2 << 20
TEXT = re.compile(r"^(?:licen[sc]e|copying|notice|copyright)(?:$|[._-])", re.I)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def require(condition, msg):
    if not condition:
        raise ValueError(msg)


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        raise ValueError("unexpected registry redirect")


def fetch(url, host, limit=48 << 20):
    parsed = urlparse(url)
    require(parsed.scheme == "https" and parsed.netloc == host and not parsed.fragment,
            "unexpected registry location")
    with build_opener(NoRedirect).open(url, timeout=40) as response:
        data = response.read(limit + 1)
    require(len(data) <= limit, "download limit")
    return data


def normalize(name):
    return re.sub("[-_.]+", "-", name.lower())


def read_members(data, wheel):
    selected = {}
    total = 0

    def add(path, size, stream):
        nonlocal total
        require(path not in selected and 0 < size <= MAX_FILE, "ambiguous archive member")
        total += size
        require(total <= 8 << 20, "notice limit")
        body = stream.read(size + 1)
        require(len(body) == size, "truncated member")
        selected[path] = body

    if wheel:
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            for info in z.infolist():
                path = info.filename
                if info.is_dir() or not re.match(r"^[^/]+\.dist-info/", path):
                    continue
                if path.endswith(".dist-info/METADATA") or TEXT.match(PurePosixPath(path).name):
                    with z.open(info) as stream:
                        add(path, info.file_size, stream)
    else:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r|gz") as tar:
            for i, info in enumerate(tar):
                require(i < 20000 and info.offset + info.size < 128 << 20, "tar limit")
                if not info.isfile() or not re.fullmatch("package/[^/]+", info.name):
                    continue
                if info.name == "package/package.json" or TEXT.match(PurePosixPath(info.name).name):
                    with tar.extractfile(info) as stream:
                        add(info.name, info.size, stream)
    return selected


def decode(raw):
    try:
        return raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        return raw.decode("latin-1")


def inspect(data, wheel, name, version):
    members = read_members(data, wheel)
    if wheel:
        path, = [k for k in members if k.endswith(".dist-info/METADATA")]
        meta = BytesParser(policy=default).parsebytes(members.pop(path))
        require(normalize(meta["Name"]) == normalize(name) and meta["Version"] == version,
                "unexpected Python identity")
        label = meta.get("License-Expression") or meta.get("License")
        kind = "metadata"
        if not label or label.strip().upper() == "UNKNOWN":
            label = " / ".join(c.split(" :: ")[-1] for c in meta.get_all("Classifier", [])
                               if c.startswith("License :: ") and not c.endswith("Approved"))
            kind = "classifier"
    else:
        meta = json.loads(members.pop("package/package.json"))
        require((meta["name"], meta["version"]) == (name, version), "unexpected npm identity")
        label = meta.get("license")
        kind = "metadata"
    texts = {k: decode(v) for k, v in members.items() if v.strip()}
    if label and (not isinstance(label, str) or len(label) > 160 or "\n" in label):
        label, kind = "see publisher metadata", "long-form"
    return label, kind, texts


def npm_package(name, version, lock):
    pkg = lock["node_modules/" + name]
    require(pkg["version"] == version, "npm lock mismatch")
    url = pkg["resolved"]
    require(url.startswith("https://registry.npmjs.org/" + name + "/-/"), "unexpected npm URL")
    data = fetch(url, "registry.npmjs.org")
    actual = "sha512-" + base64.b64encode(hashlib.sha512(data).digest()).decode()
    require(actual == pkg["integrity"], "npm digest mismatch")
    return data, url, "npm-lock"


def wheel_package(name, version, source, *, source_dist=False):
    require(re.fullmatch(r"[\w.-]+", name) and re.fullmatch(r"[\w.-]+", version), "unexpected name")
    meta = json.loads(fetch(f"https://pypi.org/pypi/{name}/{version}/json", "pypi.org", 8 << 20))
    locked = source == "backend/requirements.lock"
    require(locked or source == "backend/requirements-ml.txt", "invalid input")
    entries = (ROOT / source).read_text().replace("\\\n", " ").splitlines()
    entry, = [line for line in entries if "==" in line and not line.startswith("#")
              and normalize(line.split("==")[0]) == normalize(name)
              and line.split("==")[1].split()[0] == version]
    pins = set(re.findall(r"--hash=sha256:([a-f0-9]{64})", entry))
    allowed = [w for w in meta["urls"] if w["packagetype"] == ("sdist" if source_dist else "bdist_wheel") and not w["yanked"]
               and (not locked or w["digests"]["sha256"] in pins) and w["size"] < 48 << 20]
    if source_dist and not allowed:
        return None
    require(allowed, "no eligible archive")
    def priority(w):
        fn = w["filename"]
        return (not ("-any.whl" in fn or "-cp312-" in fn),
                not ("manylinux" in fn and "x86_64" in fn), w["size"], fn)
    chosen = min(allowed, key=priority)
    data = fetch(chosen["url"], "files.pythonhosted.org")
    require(digest(data) == chosen["digests"]["sha256"], "wheel digest mismatch")
    return data, chosen["url"], "pip-lock" if locked else "pypi-digest-only"


def has_license(files):
    return any(re.match(r"^(?:licen[sc]e|copying)", PurePosixPath(k).name, re.I)
               and t.strip() and "\ufffd" not in t for k, t in files.items())


def source_texts(name, version, source):
    package = wheel_package(name, version, source, source_dist=True)
    if not package:
        return None, {}
    data, url, pin = package
    texts = {}
    with tarfile.open(fileobj=io.BytesIO(data), mode="r|gz") as tar:
        for i, item in enumerate(tar):
            require(i < 30000 and item.offset + item.size < 192 << 20, "source archive limit")
            path = PurePosixPath(item.name)
            if not item.isfile() or len(path.parts) > 3 or not TEXT.match(path.name):
                continue
            if len(path.parts) == 3 and path.parts[1] not in ("licenses", name, "cpp_src"):
                continue
            require(0 < item.size <= MAX_FILE and len(texts) < 20, "source licence limit")
            with tar.extractfile(item) as f:
                texts[item.name] = decode(f.read(item.size))
    return dict(url=url, pin=pin, sha256=digest(data)), texts


# Upstream text stays distinct from a licence actually included in the binary.
# Commit references for the three stub wheels are published with their PyPI releases.
STUBS = {
    ("types-redis", "4.6.0.20241004"): "d16fe74e1f7a56ae05dfaa2fad595d5184c574d6",
    ("types-pyyaml", "6.0.12.20240917"): "3266319a76057a531f2ec2c8d8725aee16586629",
    ("types-pyopenssl", "24.1.0.20240722"): "964d1d73ae46b310c58de363ed687d15b9792793",
}
EXTERNAL_TERMS = {
    ("gsap", "3.15.1"): {
        "terms": "https://gsap.com/standard-license/",
        "source": "https://github.com/greensock/GSAP/blob/5e6c35ff8eedea12d4f229129def635277d8b0f2/package.json#L66",
    },
    ("@napi-rs/lzma-linux-x64-gnu", "1.5.1"): {
        "source": "https://github.com/Brooooooklyn/lzma/blob/f164df92d83e095f195d628b1a68a141ae2eb638/package.json",
    },
}


def upstream(name, version, data):
    ref = (name, version)
    if ref in STUBS:
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            path, = [p for p in z.namelist() if p.endswith(".dist-info/METADATA")]
            require(STUBS[ref].encode() in z.read(path), "typeshed provenance mismatch")
        location = "python/typeshed/" + STUBS[ref]
        expected = "295f8538c94ae5c3043301cf7cff1c852dab6a786a8ddee471e061b40d5ecabe"
    elif ref == ("saxes", "6.0.0"):
        location = "lddubeau/saxes/211fa0ebec9b628affc09219199639887174bfc3"
        expected = "0fac2374380621b22e6b50451057721a9c52935b02d16d106a9f04897f061d0e"
    else:
        return EXTERNAL_TERMS.get(ref), {}
    url = "https://raw.githubusercontent.com/" + location + "/LICENSE"
    content = fetch(url, "raw.githubusercontent.com", MAX_FILE)
    require(digest(content) == expected, "unexpected upstream notice")
    return dict(url=url, sha256=expected), {"upstream/LICENSE": content.decode()}


def resolve(component, lock, context):
    ref, name, version = (component[k] for k in ("bom-ref", "name", "version"))
    source = ref.split("#")[0]
    wheel = component["purl"].startswith("pkg:pypi/")
    data, url, pin = (wheel_package(name, version, source) if wheel
                      else npm_package(name, version, lock))
    label, kind, texts = inspect(data, wheel, name, version)
    origin = "direct"
    related = None
    if wheel and not has_license(texts):
        related, other = source_texts(name, version, source)
        if has_license(other):
            origin = "source-review"
            texts.update(other)
    if not wheel and not has_license(texts):
        # A family notice is useful context, never evidence of the child archive's rights.
        for family in ("rollup", "esbuild"):
            if not name.startswith("@" + family + "/"):
                continue
            parent = lock["node_modules/" + family]
            if (parent["version"] == version == parent.get("optionalDependencies", {}).get(name)
                    and parent["license"] == label and label == "MIT"):
                origin = "family-review"
                related, texts = context[family]
    if not has_license(texts):
        related, extra = upstream(name, version, data)
        texts.update(extra)
        origin = "upstream-review" if has_license(texts) else "text-missing"
    if not label:
        kind = "label-missing"
    info = dict(ref=ref, origin=origin, pin=pin, url=url, sha256=digest(data),
                label=label, label_source=kind, related=related,
                files={k: digest(v.encode()) for k, v in texts.items()})
    return info, texts


def collect():
    components = json.loads((ROOT / "scripts/c4_sbom.json").read_text())["components"]
    compliance = json.loads((ROOT / "scripts/c4_compliance.json").read_text())
    lock = json.loads((ROOT / "frontend/package-lock.json").read_text())["packages"]
    refs = [c["bom-ref"] for c in components]
    require(len(set(refs)) == len(refs) and refs == [r["component"] for r in compliance["notices"]],
            "SBOM mismatch")
    todo = [c for c, r in zip(components, compliance["notices"]) if r["status"] == "missing"]
    pins = json.loads(Path(__file__).with_name("notice_inputs.json").read_text())
    require(set(pins) == {c["bom-ref"] for c in todo}, "reconcile changed legal inventory")
    context = {}
    for family in ("esbuild", "rollup"):
        version = lock["node_modules/" + family]["version"]
        data, url, _ = npm_package(family, version, lock)
        label, _, texts = inspect(data, False, family, version)
        require(label == "MIT" and has_license(texts), "no matching family evidence")
        context[family] = (dict(name=family, version=version, url=url, sha256=digest(data)), texts)

    def process(c):
        try:
            info, files = resolve(c, lock, context)
            require(info["sha256"] == pins[c["bom-ref"]], "review archive changed")
            return info, files
        except Exception as e:
            return dict(ref=c["bom-ref"], origin="unresolved", error=type(e).__name__), {}

    with ThreadPoolExecutor(max_workers=4) as pool:
        return list(pool.map(process, todo))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path, help="New private directory outside the checkout")
    parser.add_argument("--require-direct", action="store_true",
                        help="Fail if a notice needs additional research or a different source")
    parser.add_argument("--collect", action="store_true", required=True)
    args = parser.parse_args()
    out = args.directory.resolve()
    require(not out.is_relative_to(ROOT), "private directory required")
    out.mkdir(mode=0o700)
    results = collect()
    rows = [r for r, _ in results]
    counts = Counter(r["origin"] for r in rows)
    print("Notice evidence only", len(results), dict(counts), "DISTRIBUTION HOLD")
    for i, (r, texts) in enumerate(results):
        print("Receipt", i, r["origin"], r.get("label_source", r.get("error")),
              r.get("pin", "-"), r.get("sha256", "-"), digest(json.dumps(r.get("files", {}), sort_keys=True).encode()))
    data = json.dumps(dict(status="HOLD", rows=rows), sort_keys=True, indent=2)
    (out / "receipts.json").write_text(data + "\n", encoding="utf8")
    original = json.loads((ROOT / "scripts/c4_compliance.json").read_text())["notices"]
    supplement = {entry["ref"]: (entry, files) for entry, files in results}
    draft = ["PRIVATE DRAFT - HOLD - NOT FOR DISTRIBUTION"]
    for row in original:
        item, extra = supplement.get(row["component"], ({}, {}))
        draft.extend(["", row["component"], item.get("origin", "previous review"),
                      str(item.get("label") or row["license"])])
        seen = set()
        for source in (row["texts"], extra):
            for name, body in source.items():
                if body not in seen:
                    draft.extend([name, body])
                    seen.add(body)
        if not seen:
            draft.append("MISSING - consult publisher and legal reviewer")
    (out / "NOTICE.private.txt").write_text("\n".join(draft), encoding="utf8")
    require(not counts["unresolved"], "missing registry data or identity mismatch")
    if args.require_direct:
        require(all(r["origin"] == "direct" and r["label_source"] == "metadata" for r in rows),
                "direct publisher evidence incomplete")
