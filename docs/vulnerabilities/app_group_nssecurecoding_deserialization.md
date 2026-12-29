# NSSecureCoding-Off Deserialization Across a Shared App Group

<!-- dvma:generated-stub -->
> **Training only.** This is an intentional vulnerability. See the root README disclaimer.

| Field | Value |
|-------|-------|
| ID | `app_group_nssecurecoding_deserialization` |
| Category | `storage` |
| Difficulty | medium |
| OWASP Mobile Top 10 (2024) | M8 |
| MASVS | MASVS-STORAGE-2, MASVS-CODE-4 |
| MASWE | MASWE-0087 |
| CWE | CWE-502 |
| Suggested tools | frida, class-dump |

## Description

The app reads an archived object from a shared App Group container with NSKeyedUnarchiver and requiresSecureCoding = false, so any other app in the same App Group writes a crafted archive whose top-level class is attacker-chosen and the reader instantiates it (CWE-502 object substitution / type confusion). The secure path uses requiresSecureCoding = true with an explicit allowed class and refuses any other top-level class.

## Reproduce in the app

DVMA is the harness: open **NSSecureCoding-Off Deserialization Across a Shared App Group** (`app_group_nssecurecoding_deserialization`) from the home index, tap the demo action, and read the on-screen evidence panel, which prints the concrete proof (leaked value, accepted replay, executed payload, or unauthorized result). Where a module provides a secure/hardened action, run it too and confirm the same attack is rejected. The published docs site renders a full step-by-step playbook for this module from the registry, including the optional on-device tooling path below.

## Expected tooling

- frida
- class-dump

## Standards mapping

- OWASP Mobile Top 10 (2024): M8
- OWASP MASVS: MASVS-STORAGE-2, MASVS-CODE-4
- OWASP MASWE: MASWE-0087
- CWE: CWE-502
