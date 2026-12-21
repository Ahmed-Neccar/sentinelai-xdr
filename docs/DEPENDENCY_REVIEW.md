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

All 17 proposals below remain pending independent candidate runs. These decisions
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
