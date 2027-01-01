# RC3 dependency-audit scope

The scheduled and dependency-change GitHub Actions workflow audits:

- The hash-pinned backend lock and hash-pinned sensor lock; the sensor lock covers the existing pinned inventory.
- The optional research/ML graph from `backend/requirements-ml.txt`. Its direct requirements are version-pinned, but its transitive graph is not a hash lock. The audit resolves those dependencies independently on Linux and Windows/Python 3.12 so platform-specific packages are not silently omitted. Resolution errors fail this job; advisories are not ignored.
- The frontend production dependency graph and the complete frontend package-lock graph, explicitly including development/build dependencies. The complete audit runs even when the production audit fails, unless the workflow has been cancelled.

These checks run on relevant pull requests, master/main dependency/workflow changes, and the weekly scheduled audit. They use public package inventory and published advisories. They neither install research extras into the production image nor run research jobs.

A clean audit is a point-in-time advisory result, not proof of dependency integrity or production readiness. If an optional dependency is reported, review and retest it separately rather than silently relaxing the policy or promoting optional extras to production.
