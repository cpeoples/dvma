# Improper Cryptographic Key Generation (reproducible low-entropy key)

<!-- dvma:generated-stub -->
> **Training only.** This is an intentional vulnerability. See the root README disclaimer.

| Field | Value |
|-------|-------|
| ID | `improper_crypto_key_generation` |
| Category | `crypto` |
| Difficulty | medium |
| OWASP Mobile Top 10 (2024) | M10 |
| MASVS | MASVS-CRYPTO-1, MASVS-CRYPTO-2 |
| MASWE | MASWE-0013 |
| MASTG (v2 tests) | MASTG-TEST-0204, MASTG-TEST-0208 |
| CWE | CWE-331, CWE-332, CWE-336 |
| Suggested tools | frida, jadx, python |

## Description

The AES-256 key is derived from a non-cryptographic PRNG (dart:math Random) seeded with a fixed, guessable value, so the key is fully reproducible. The module encrypts a secret with real AES-GCM, then an attacker who knows only the seed regenerates the identical key bytes and decrypts the ciphertext - proven by equal key bytes and recovered plaintext. On-device the native panel mints a real AndroidKeyStore AES-256 key whose material never leaves the keystore. The secure path keys from a CSPRNG, so regeneration yields a different key and the GCM tag check rejects it.

## Reproduce in the app

DVMA is the harness: open **Improper Cryptographic Key Generation (reproducible low-entropy key)** (`improper_crypto_key_generation`) from the home index, tap the demo action, and read the on-screen evidence panel, which prints the concrete proof (leaked value, accepted replay, executed payload, or unauthorized result). Where a module provides a secure/hardened action, run it too and confirm the same attack is rejected. The published docs site renders a full step-by-step playbook for this module from the registry, including the optional on-device tooling path below.

## Expected tooling

- frida
- jadx
- python

## Standards mapping

- OWASP Mobile Top 10 (2024): M10
- OWASP MASVS: MASVS-CRYPTO-1, MASVS-CRYPTO-2
- OWASP MASWE: MASWE-0013
- OWASP MASTG (v2 tests): MASTG-TEST-0204, MASTG-TEST-0208
- CWE: CWE-331, CWE-332, CWE-336
