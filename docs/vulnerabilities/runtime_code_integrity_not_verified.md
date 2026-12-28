# Runtime Code Integrity Not Verified

<!-- dvma:generated-stub -->
> **Training only.** This is an intentional vulnerability. See the root README disclaimer.

| Field | Value |
|-------|-------|
| ID | `runtime_code_integrity_not_verified` |
| Category | `resilience` |
| Difficulty | hard |
| OWASP Mobile Top 10 (2024) | M7 |
| MASVS | MASVS-RESILIENCE-3 |
| MASWE | MASWE-0058 |
| MASTG (v2 tests) | MASTG-TEST-0224 |
| CWE | CWE-353, CWE-494 |
| Suggested tools | apktool, jadx, frida |

## Description

The app performs a privileged action without ever verifying its own running code is the genuine, unmodified build. The vulnerable path gates only on a mutable client flag, so a repackaged, re-signed build sets it true and proceeds. The secure path consults the REAL runtime signing-certificate hash (measured natively) and proceeds only if it matches a pinned known-good value, so a re-signed build with a different signing cert is refused. Distinct from anti_tampering_integrity_bypass (which bypasses a check that exists): here the runtime integrity verification is absent.

## Reproduce in the app

DVMA is the harness: open **Runtime Code Integrity Not Verified** (`runtime_code_integrity_not_verified`) from the home index, tap the demo action, and read the on-screen evidence panel, which prints the concrete proof (leaked value, accepted replay, executed payload, or unauthorized result). Where a module provides a secure/hardened action, run it too and confirm the same attack is rejected. The published docs site renders a full step-by-step playbook for this module from the registry, including the optional on-device tooling path below.

## Expected tooling

- apktool
- jadx
- frida

## Standards mapping

- OWASP Mobile Top 10 (2024): M7
- OWASP MASVS: MASVS-RESILIENCE-3
- OWASP MASWE: MASWE-0058
- OWASP MASTG (v2 tests): MASTG-TEST-0224
- CWE: CWE-353, CWE-494
