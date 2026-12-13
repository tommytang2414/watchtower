# Watchtower dependency inventory

`requirements.lock` pins 40 packages for Linux x86_64 CPython 3.10, including Uvicorn standard extras. Its `scanner-source-sha256` header binds the raw LF bytes of `requirements.txt`. Regenerate and verify both when changing declared requirements. The six named transitive security floors in the declaration also apply to an unlocked install. Keep the exact lock for a controlled rollout.

On 13 December 2026, the source lock adopted six releases for the 18 Watchtower cases (4 Critical, 14 High) in the accepted Scanner/AVM cohort. All 34 other version and artifact blocks stayed byte-identical to the prior lock. Linux 3.10 resolution and download verified all 40 wheel hashes. Windows 3.10 installed 41 packages under the Windows platform lock and passed the dependency check and 60 isolated tests. The static Scanner lock parser returned 40 exact entries with no gaps.

The source candidate and isolated Windows test environment are verified. The current live dependency inventory, Linux application execution and VPS cutover still need separate evidence. `deploy.ps1` installs unlocked requirements during a normal deploy. Use the established controlled dependency cutover process if later approved, preserving the old live environment for rollback. The earlier three-package candidate is historical evidence. Restore the pre-change declaration and lock together for source rollback.

The prior source lock recorded the Linux service inventory captured on 28 November. That historical binding cannot be used as current runtime evidence.
