# Resource Obfuscation Not Implemented

<!-- dvma:generated-stub -->
> **Training only.** This is an intentional vulnerability. See the root README disclaimer.

| Field | Value |
|-------|-------|
| ID | `resource_obfuscation_not_implemented` |
| Category | `resilience` |
| Difficulty | easy |
| OWASP Mobile Top 10 (2024) | M7 |
| MASVS | MASVS-RESILIENCE-3 |
| MASWE | MASWE-0060 |
| MASTG (v2 tests) | MASTG-TEST-0214 |
| CWE | CWE-312, CWE-316 |
| Suggested tools | strings, apktool, jadx |

## Description

A sensitive API secret is shipped in cleartext inside the app resources, so a trivial strings scan of the package recovers it with no reverse engineering. The module runs a strings-style scan: it recovers the live secret from the vulnerable resource, and finds only high-entropy bytes in the secure resource, which stores the secret encrypted at rest under a runtime-derived key while the app still recovers it at runtime.

## Reproduce in the app

DVMA is the harness: open **Resource Obfuscation Not Implemented** (`resource_obfuscation_not_implemented`) from the home index, tap the demo action, and read the on-screen evidence panel, which prints the concrete proof (leaked value, accepted replay, executed payload, or unauthorized result). Where a module provides a secure/hardened action, run it too and confirm the same attack is rejected. The published docs site renders a full step-by-step playbook for this module from the registry, including the optional on-device tooling path below.

## Expected tooling

- strings
- apktool
- jadx

## Standards mapping

- OWASP Mobile Top 10 (2024): M7
- OWASP MASVS: MASVS-RESILIENCE-3
- OWASP MASWE: MASWE-0060
- OWASP MASTG (v2 tests): MASTG-TEST-0214
- CWE: CWE-312, CWE-316
