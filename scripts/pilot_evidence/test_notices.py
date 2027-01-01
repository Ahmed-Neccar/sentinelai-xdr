import io
import json
import tarfile
import unittest
import zipfile
from unittest.mock import patch

from scripts.pilot_evidence import notices as n


def archive(files):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as z:
        for name, data in files.items():
            item = tarfile.TarInfo(name)
            item.size = len(data)
            z.addfile(item, io.BytesIO(data))
    return buf.getvalue()


class ArchiveTests(unittest.TestCase):
    def test_npm_identity_and_scope(self):
        files = {"package/package.json": b'{"name":"a","version":"2","license":"MIT"}',
                 "package/LICENSE": b"sample", "package/something/LICENSE": b"other",
                 "../LICENSE": b"not read"}
        blob = archive(files)
        self.assertEqual(n.inspect(blob, False, "a", "2"),
                         ("MIT", "metadata", {"package/LICENSE": "sample"}))
        with self.assertRaises(ValueError):
            n.inspect(blob, False, "a", "3")

    def test_python_classifier_label_distinct_from_licence(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr("x.dist-info/METADATA",
                       "Name: xy_z\nVersion: 1\nClassifier: License :: OSI Approved :: MIT License\n")
            z.writestr("x.dist-info/licenses/LICENSE.txt", "example")
        label, kind, texts = n.inspect(buf.getvalue(), True, "xy-z", "1")
        self.assertEqual((label, kind), ("MIT License", "classifier"))
        self.assertTrue(n.has_license(texts))
        self.assertFalse(n.has_license({"NOTICE": "example"}))
        with self.assertRaises(ValueError):
            n.inspect(buf.getvalue(), True, "another", "1")

    def test_incomplete_does_not_inherit_parent(self):
        name = "@esbuild/sample"
        c = {"bom-ref": "node_modules/x#pkg:npm/x@1", "purl": "pkg:npm/x@1",
             "name": name, "version": "1"}
        parent = dict(license="MIT", version="1", optionalDependencies={name: "1"})
        body = archive({"package/package.json": json.dumps(
            dict(name=name, version="1", license="MIT")).encode()})
        ctx = {"esbuild": ({"name": "esbuild"}, {"LICENSE": "example"})}
        with patch.object(n, "npm_package", return_value=(body, "fixture", "npm-lock")):
            def result():
                return n.resolve(c, {"node_modules/esbuild": parent}, ctx)[0]["origin"]
            self.assertEqual(result(), "family-review")
            parent["version"] = "2"
            self.assertEqual(result(), "text-missing")

    def test_digest_mismatch_and_nonregistry(self):
        pkg = dict(version="1", resolved="https://registry.npmjs.org/a/-/a.tgz", integrity="bad")
        with patch.object(n, "fetch", return_value=b"sample"):
            with self.assertRaisesRegex(ValueError, "digest"):
                n.npm_package("a", "1", {"node_modules/a": pkg})
        with self.assertRaisesRegex(ValueError, "location"):
            n.fetch("https://example.invalid/", "pypi.org")

    def test_encoded_metadata_and_versioned_source_fallback(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr("demo.dist-info/METADATA",
                       "Name: demo\nVersion: 1\nLicense: Copyright © fixture\n".encode())
        pkg = {"bom-ref": "x#pkg:pypi/demo@1", "purl": "pkg:pypi/demo@1",
               "name": "demo", "version": "1"}
        sdist = archive({"demo-1/LICENSE": b"example"})
        with patch.object(n, "wheel_package", side_effect=[
                (buf.getvalue(), "w", "pip-lock"), (sdist, "s", "pip-lock")]):
            rec, _ = n.resolve(pkg, {}, {})
        self.assertEqual(rec["label"], "Copyright © fixture")
        self.assertEqual(rec["origin"], "source-review")
        self.assertEqual(rec["related"]["sha256"], n.digest(sdist))

    def test_distinct_upstream_and_external_references(self):
        related, texts = n.upstream("gsap", "3.15.1", b"")
        self.assertIn("terms", related)
        self.assertEqual(texts, {})
        self.assertEqual(n.upstream("gsap", "2", b""), (None, {}))
        with patch.object(n, "fetch", return_value=b"changed"):
            with self.assertRaisesRegex(ValueError, "upstream notice"):
                n.upstream("saxes", "6.0.0", b"")
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr("x.dist-info/METADATA", "generated from a different revision")
        with self.assertRaisesRegex(ValueError, "provenance"):
            n.upstream("types-redis", "4.6.0.20241004", buf.getvalue())

    def test_notice_pins_are_bound_to_current_missing_refs(self):
        pins = json.loads(n.Path(n.__file__).with_name("notice_inputs.json").read_text())
        original = json.loads((n.ROOT / "scripts/c4_compliance.json").read_text())["notices"]
        self.assertEqual(set(pins), {x["component"] for x in original if x["status"] == "missing"})
        for pin in pins.values():
            self.assertRegex(pin, "^[a-f0-9]{64}$")
