# Cryptographic Key Access Not Restricted (no user-auth binding)

<!-- dvma:generated-stub -->
> **Training only.** This is an intentional vulnerability. See the root README disclaimer.

| Field | Value |
|-------|-------|
| ID | `crypto_key_access_not_restricted` |
| Category | `crypto` |
| Difficulty | medium |
| OWASP Mobile Top 10 (2024) | M10 |
| MASVS | MASVS-CRYPTO-2, MASVS-AUTH-2 |
| MASWE | MASWE-0016 |
| MASTG (v2 tests) | MASTG-TEST-0208 |
| CWE | CWE-522, CWE-269 |
| Suggested tools | frida, adb |

## Description

A key that authorizes payments is created with no user-authentication binding, so any in-app code path uses it the moment the device is unlocked - no biometric, no per-use authorization. The vulnerable path uses the key and leaks the protected operation with zero auth; the secure path requires a fresh authentication token bound to this exact key (the app-level equivalent of setUserAuthenticationRequired), refusing no-token and expired-token use. On the Pixel the native panel arms a real AndroidKeyStore key with setUserAuthenticationRequired(true).

## Reproduce in the app

DVMA is the harness: open **Cryptographic Key Access Not Restricted (no user-auth binding)** (`crypto_key_access_not_restricted`) from the home index, tap the demo action, and read the on-screen evidence panel, which prints the concrete proof (leaked value, accepted replay, executed payload, or unauthorized result). Where a module provides a secure/hardened action, run it too and confirm the same attack is rejected. The published docs site renders a full step-by-step playbook for this module from the registry, including the optional on-device tooling path below.

## Expected tooling

- frida
- adb

## Standards mapping

- OWASP Mobile Top 10 (2024): M10
- OWASP MASVS: MASVS-CRYPTO-2, MASVS-AUTH-2
- OWASP MASWE: MASWE-0016
- OWASP MASTG (v2 tests): MASTG-TEST-0208
- CWE: CWE-522, CWE-269
