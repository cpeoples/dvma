# Parcel/Bundle Type-Mismatch Deserialization DoS

<!-- dvma:generated-stub -->
> **Training only.** This is an intentional vulnerability. See the root README disclaimer.

| Field | Value |
|-------|-------|
| ID | `parcel_bundle_type_mismatch_dos` |
| Category | `platform` |
| Difficulty | medium |
| OWASP Mobile Top 10 (2024) | M8 |
| MASVS | MASVS-PLATFORM-1, MASVS-CODE-4 |
| MASWE | MASWE-0087 |
| CWE | CWE-502, CWE-248 |
| Suggested tools | frida, adb |

## Description

A component reads a typed extra from a Bundle received across IPC and trusts the declared type, so an attacker crafts a Bundle whose stored value type does not match the requested type and unparceling throws an unchecked exception. When the reader is a privileged process that eagerly deserializes attacker extras, the throw crashes it - a denial of service (MobiSys 2026 Bundle-mismatch class). The secure reader validates the stored type and returns null on mismatch instead of throwing.

## Reproduce in the app

DVMA is the harness: open **Parcel/Bundle Type-Mismatch Deserialization DoS** (`parcel_bundle_type_mismatch_dos`) from the home index, tap the demo action, and read the on-screen evidence panel, which prints the concrete proof (leaked value, accepted replay, executed payload, or unauthorized result). Where a module provides a secure/hardened action, run it too and confirm the same attack is rejected. The published docs site renders a full step-by-step playbook for this module from the registry, including the optional on-device tooling path below.

## Expected tooling

- frida
- adb

## Standards mapping

- OWASP Mobile Top 10 (2024): M8
- OWASP MASVS: MASVS-PLATFORM-1, MASVS-CODE-4
- OWASP MASWE: MASWE-0087
- CWE: CWE-502, CWE-248
