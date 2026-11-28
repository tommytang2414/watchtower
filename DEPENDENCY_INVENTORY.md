# Dependency inventory — 28 November 2026

`requirements.lock` records 40 packages; Linux x86_64 CPython3.10, including uvicorn[standard]. Every version matches the captured service interpreter.

This lock inventories current versions, including known advisory matches. It is not a security upgrade. deploy.ps1 still installs requirements.txt; service restart, dependency update and lock enforcement were not performed.

The lock includes exact versions and distribution hashes. It was generated with uv pip compile, public PyPI metadata, --no-build and no target-code execution. Source requirements were snapshotted before resolution. The scanner-source-sha256 header binds the raw bytes of the sibling .txt declaration; after any declaration edit or line-ending conversion, regenerate and reverify the binding. Scanner preserves package findings but reports partial coverage on binding drift. Retain platform and source-versus-runtime distinctions when updating.

Verification: resolution succeeded; Scanner parsed every locked package with zero unsupported/unpinned entries. No package was installed into an application environment. Private resolution logs, source snapshots and receipts are retained by DEV-01 under DevOps-Scanner/evidence/inventory-closure-20261128. uv acquired its managed Python3.11 resolver runtime while resolving the separate WinWin profile; no application interpreter was replaced.

These are source inventory closure results, not proof of safe dependencies, complete dynamic/system dependencies, current deployment parity or remediation. Application execution and production acceptance remain separate.

The two declared requirements files use scoped LF attributes so Git and working-tree source hashes remain identical across supported checkouts.
