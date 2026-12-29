# Compiler Security Features Not Used (PIE/RELRO/canary/FORTIFY)

<!-- dvma:generated-stub -->
> **Training only.** This is an intentional vulnerability. See the root README disclaimer.

| Field | Value |
|-------|-------|
| ID | `compiler_security_features_not_used` |
| Category | `code_quality` |
| Difficulty | medium |
| OWASP Mobile Top 10 (2024) | M7 |
| MASVS | MASVS-CODE-2 |
| MASWE | MASWE-0045 |
| MASTG (v2 tests) | MASTG-TEST-0224 |
| CWE | CWE-693 |
| Suggested tools | checksec, readelf, r2 |

## Description

Android-only: the module reads the REAL ELF of the shipped libdvma_native.so on the device (ET_DYN for PIE, PT_GNU_RELRO, __stack_chk_fail, FORTIFY _chk wrappers) and reports which compiler/linker exploit mitigations are actually present, read from the binary bytes, then evaluates them against the hardened expectation. There is no ELF parity on iOS (ARC is the iOS analogue), so this module does not display on iOS.

## Reproduce in the app

DVMA is the harness: open **Compiler Security Features Not Used (PIE/RELRO/canary/FORTIFY)** (`compiler_security_features_not_used`) from the home index, tap the demo action, and read the on-screen evidence panel, which prints the concrete proof (leaked value, accepted replay, executed payload, or unauthorized result). Where a module provides a secure/hardened action, run it too and confirm the same attack is rejected. The published docs site renders a full step-by-step playbook for this module from the registry, including the optional on-device tooling path below.

## Expected tooling

- checksec
- readelf
- r2

## Standards mapping

- OWASP Mobile Top 10 (2024): M7
- OWASP MASVS: MASVS-CODE-2
- OWASP MASWE: MASWE-0045
- OWASP MASTG (v2 tests): MASTG-TEST-0224
- CWE: CWE-693
