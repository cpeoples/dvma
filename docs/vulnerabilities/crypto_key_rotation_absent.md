# Cryptographic Key Rotation Not Implemented

<!-- dvma:generated-stub -->
> **Training only.** This is an intentional vulnerability. See the root README disclaimer.

| Field | Value |
|-------|-------|
| ID | `crypto_key_rotation_absent` |
| Category | `crypto` |
| Difficulty | medium |
| OWASP Mobile Top 10 (2024) | M10 |
| MASVS | MASVS-CRYPTO-2 |
| MASWE | MASWE-0015 |
| MASTG (v2 tests) | MASTG-TEST-0208 |
| CWE | CWE-320, CWE-324 |
| Suggested tools | frida, adb |

## Description

The app wraps records under a single static key that is never rotated, so one leaked key decrypts every record ever written. The vulnerable path wraps two epochs of data with real AES-GCM under one key and a single leaked key decrypts both. The secure path versions keys: each record is tagged with the wrapping key version, rotation mints a fresh current key, and a leaked OLD key decrypts only its own epoch and genuinely fails the GCM tag check on newer records, containing the compromise. On the Pixel the native panel maintains real AndroidKeyStore versioned aliases.

## Reproduce in the app

DVMA is the harness: open **Cryptographic Key Rotation Not Implemented** (`crypto_key_rotation_absent`) from the home index, tap the demo action, and read the on-screen evidence panel, which prints the concrete proof (leaked value, accepted replay, executed payload, or unauthorized result). Where a module provides a secure/hardened action, run it too and confirm the same attack is rejected. The published docs site renders a full step-by-step playbook for this module from the registry, including the optional on-device tooling path below.

## Expected tooling

- frida
- adb

## Standards mapping

- OWASP Mobile Top 10 (2024): M10
- OWASP MASVS: MASVS-CRYPTO-2
- OWASP MASWE: MASWE-0015
- OWASP MASTG (v2 tests): MASTG-TEST-0208
- CWE: CWE-320, CWE-324
