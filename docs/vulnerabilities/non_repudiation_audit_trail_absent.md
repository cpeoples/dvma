# Lack of Non-Repudiation for Critical Actions

<!-- dvma:generated-stub -->
> **Training only.** This is an intentional vulnerability. See the root README disclaimer.

| Field | Value |
|-------|-------|
| ID | `non_repudiation_audit_trail_absent` |
| Category | `auth` |
| Difficulty | medium |
| OWASP Mobile Top 10 (2024) | M3 |
| MASVS | MASVS-AUTH-3 |
| MASWE | MASWE-0025 |
| MASTG (v2 tests) | MASTG-TEST-0231 |
| CWE | CWE-778, CWE-306 |
| Suggested tools | frida, sqlite3 |

## Description

Critical actions (money transfers) are recorded in a plain, mutable log with no integrity protection, so an attacker who reaches the log edits or deletes an entry and the action becomes deniable and untraceable. The module proves this with a real hash-chained, RSA-signed audit trail: the plain log cannot detect a rewrite, while editing or deleting an entry in the signed chain breaks the signature/chain link and is genuinely detected (non-repudiation).

## Reproduce in the app

DVMA is the harness: open **Lack of Non-Repudiation for Critical Actions** (`non_repudiation_audit_trail_absent`) from the home index, tap the demo action, and read the on-screen evidence panel, which prints the concrete proof (leaked value, accepted replay, executed payload, or unauthorized result). Where a module provides a secure/hardened action, run it too and confirm the same attack is rejected. The published docs site renders a full step-by-step playbook for this module from the registry, including the optional on-device tooling path below.

## Expected tooling

- frida
- sqlite3

## Standards mapping

- OWASP Mobile Top 10 (2024): M3
- OWASP MASVS: MASVS-AUTH-3
- OWASP MASWE: MASWE-0025
- OWASP MASTG (v2 tests): MASTG-TEST-0231
- CWE: CWE-778, CWE-306
