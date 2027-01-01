# Security follow-up after RC2

- The [audit workflow](../.github/workflows/security.yml) covers the locked backend
  and sensor, optional ML resolution on Linux and Windows, and frontend production
  plus development inputs. Verify current runs and review findings on each candidate.
- The Linux sensor pins its base digest and installs hash-checked binary wheels.
  Current verified Debian repositories retain expiry checks. A reproducible
  OS package set and byte-identical rebuild remain open. Record installed versions
  and image digests before distribution.

See [pilot acceptance](pilot/RC_ACCEPTANCE.md) for remaining human approvals.
