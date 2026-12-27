# Dependency review for #187 C4-16

Generate the source inventory in a clean checkout with
`python backend/source_inventory.py > source.cdx.json` using UTF-8 output.
Record the commit, workflow run and file digest alongside it. Compare the result with
the inventory of each built image and deployed sensor before approval.

The source snapshot at 57fa686 has 79 backend pins, 11 sensor pins, six optional ML
requirements, 191 npm installation paths and three image references. Identical packages
in different environments stay separate. The optional ML list contains direct pins only.
The npm list includes build and development packages. Image tags do not identify the
OS packages or immutable digests. Signing, license review and artifact reconciliation
remain separate checks.

## Compatibility triage

At initial triage, all 17 proposals below were pending independent candidate runs. The later section records the actual screens. These initial decisions
are based on the repository manifests and PR titles in scope, with no dependency installation.
Keep existing locks until the relevant checks pass. Do not combine unrelated upgrades.

| PR | Change | Compatibility decision and test before merging |
| --- | --- | --- |
| #1 | setup-python 7.1 | Check pinned action revision and runner logs for both Python jobs. Require the same interpreter and lock resolution. |
| #5 | SQLAlchemy 2.1 | Regenerate backend lock. Compare migration, tenant isolation, transaction rollback and bulk insert counts. |
| #6 | Pydantic 2.14 | Diff normalized event JSON, extra-field rejection, settings and API schemas. |
| #7 | redis 8 | Test the pinned Kombu and Celery worker with a disposable broker. Require reconnect and job replay without duplicates. |
| #8 | mypy 2 | Compare new diagnostics with the 1.14 baseline and typed stubs before changing CI. |
| #9 | XGBoost 3 | Optional environment only. Rebuild fixtures and compare prior predictions, loading and disabled mode. |
| #10 | Vite 8 | Verify Node engine and plugin peer ranges with #12. Test clean install, browser startup and production build. |
| #11 | TypeScript 7 | Compare project references, compiler options, emitted files and declaration compatibility. |
| #12 | React plugin 6 | Test against both pinned and proposed Vite versions. Verify hot reload and production JSX. |
| #13 | lucide-react 1 | Inventory imported names, build and compare accessible names and icon dimensions. |
| #14 | react-dom and types | Keep React runtime, DOM and types aligned. Test rendering, focus restoration and unmount cleanup. |
| #15 | Node 26 | Check native dependencies, lock resolution and CI/build parity before changing the image. |
| #16 | setup-node 7.2 | Check pinned action, Node selection and npm cache keys on a clean runner. |
| #17 | nginx 1.31 | Test non-root startup, SPA fallback, readiness proxy and API uploads in a disposable image. |
| #19 | sensor httpx 0.29 | Refresh the sensor lock. Test mocked timeouts, retries and certificate settings. |
| #20 | Python 3.13 | The project allows 3.13. Verify all locked wheels, migrations and tests on the candidate image. |
| #21 | sensor cryptography 51 | Verify supported Windows wheels, packaging and existing certificate interoperability tests. |

For every change, record the exact old and new revisions, both lock diffs, test output,
approver and prior artifact digest. Block on missing evidence or regressions. Revert the
change and its lock together and repeat the affected checks if rollback is needed.

## Independent candidate rehearsals (2026-12-26, AI-01)

The unchanged source lock baseline was installed with Python 3.12
`pip install --require-hashes -r backend/requirements.lock` and Node 24.24.0
`npm ci`. Frontend baseline: 345/345 tests, production build passed. Source
inventory/notice mapping tests passed; this is **not** an image SBOM. Candidate
packages were installed outside the checkout, one proposal at a time, without
changing any project lock or using live services. Python candidate tests used
the existing pinned environment with a separate `PYTHONPATH` package overlay;
this is a compatibility screen, not a regenerated full lock.

| PR | Executed check | Disposition |
| --- | --- | --- |
| #1 | Manifest/action review only; no GitHub-hosted runner available. | Pending runner and pinned revision validation. |
| #5 | SQLAlchemy 2.1.8; 78 schema/index/scale/commercial tests plus 5 real PostgreSQL tenant/bulk/license regressions. | Local screen passes; independent full lock, previous-schema migrations and full regression required. |
| #6 | Pydantic 2.14.3 with its core; 125 schema, provider, settings and cloud parser tests. | Local screen passes; schema/client contract diff required. |
| #7 | redis 8.1.0; 24 production controls, scale and mocked provider tests. | Local screen passes; real Redis/Celery reconnect and replay pending. |
| #8 | mypy 2.4.1: no issues in 114 source files. | Local screen passes; refresh CI lock and verify on runner. |
| #9 | XGBoost 2.1.3 versus 3.4.1 on the same 60-row synthetic CPU binary classifier; all predicted classes agreed; each model JSON round-tripped in its own version. | CPU import/smoke only; full optional lock, cross-version artifacts and model validation pending. |
| #10 | Vite 8.3.8 with current React plugin 4.7: strict peer installation failed. | Block standalone upgrade. |
| #11 | TypeScript 7.0.2: strict install succeeded, build failed with TS2882 side-effect CSS imports. | Block until declarations/build are fixed. |
| #12 | React plugin 6.3.0: requires Vite 8; current Vite 6 rejects strict resolution. | Block standalone upgrade; test paired migration separately. |
| #13 | lucide-react 1.72.0: strict install, build, 60 test files / 345 tests passed. | Local screen passes; visual/icon inspection still needed. |
| #14 | react-dom 19.3.1: strict resolver rejected React 18.3.1. | Block until runtime and types move together. |
| #15 | Node 26.15.1 Linux x64 binary: build and 345/345 frontend tests. | Host smoke passes; actual Alpine image and CI parity pending. |
| #16 | Manifest/action review only; no GitHub-hosted runner available. | Pending cache keys, revision and runner validation. |
| #17 | Nginx candidate image unavailable (no container engine). | Pending actual image proxy and upload verification. |
| #19 | httpx 0.29.0 with dependency overlay; 19 synthetic fleet and queue tests. | Local screen passes; raw-capture-dependent sensor tests could not collect under socket restrictions. |
| #20 | Python 3.13.5, full hashed backend lock installed; 97 schema/provider/config tests plus 3 real PostgreSQL commercial/license HTTP tests. | Host/pinned-lock smoke passes; candidate image, prior-schema migration and full regression pending. |
| #21 | cryptography 51.0.1; 19 synthetic fleet and queue tests. | Local screen passes; Windows packaging/certificate interoperability pending; raw-capture-dependent tests blocked. |

No dependency PR is approved or merged on this evidence. #10, #11, #12 and #14
need explicit migration work rather than forced peer resolution. Package
candidate tests do not replace review of advisories, signed artifacts and
reconciliation of the source inventory with deployed images.
