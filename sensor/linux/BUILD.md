# Linux sensor build inputs

The Dockerfile fixes the official Python 3.12 slim-trixie image index to an immutable digest. The index was checked against Docker Hub on 2027-01-01: `sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76` (Python 3.12.16, Debian trixie, published 2026-12-19). Confirm the digest and corresponding platform manifest at the official registry when updating it.

APT uses fixed Debian and Debian Security snapshot timestamps (`20261220T000000Z`), with Release and package verification anchored to the Debian archive keyring included in the pinned base. The time-limited `Valid-Until` check is disabled **only** for these dated historical archive stanzas: current mirror freshness is not implied. Signature and package verification remain mandatory. The snapshot fixes the resolution of `tcpdump` and its transitive OS dependencies. Regularly review security advisories and deliberately refresh the base digest and dated archives together in a reviewed change; reproducible inputs are not proof of current patch coverage or byte-for-byte reproducible output.

`../requirements.lock` preserves the exact Python dependency versions used before this change, now with all non-yanked artifact SHA-256 digests from the official PyPI release API (`https://pypi.org/pypi/{name}/{version}/json`). On dependency changes, resolve the complete Python 3.12 closure, retain all required platform artifacts, obtain and review hashes from the official registry, and validate with `pip download --require-hashes --only-binary=:all:` on the supported platforms. The Dockerfile rejects sdist builds so build tooling cannot resolve from unpinned inputs. Windows x64, Linux amd64, and Linux arm64 Python-wheel resolution are the packaging verification targets; other architectures are not asserted.

## Build-only validation

From the repository root, use a unique test-only tag and the `sensor` context:

```sh
docker build --platform linux/amd64 --pull -f sensor/linux/Dockerfile -t sentinelai-sensor-buildcheck sensor
```

Building an image does not validate packet capture, raw-socket capabilities, host access, systemd, registration or signed installers. Do not treat a successful image build as authorization to run the sensor or as customer-ready deployment evidence. For source-level policy tests, run `python -m pytest sensor/tests/test_linux_build_inputs.py`.
