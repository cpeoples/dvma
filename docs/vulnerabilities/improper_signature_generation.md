# Improper Signature Generation (ECDSA nonce reuse -> key recovery)

<!-- dvma:generated-stub -->
> **Training only.** This is an intentional vulnerability. See the root README disclaimer.

| Field | Value |
|-------|-------|
| ID | `improper_signature_generation` |
| Category | `crypto` |
| Difficulty | hard |
| OWASP Mobile Top 10 (2024) | M10 |
| MASVS | MASVS-CRYPTO-1, MASVS-CRYPTO-2 |
| MASWE | MASWE-0010 |
| MASTG (v2 tests) | MASTG-TEST-0204 |
| CWE | CWE-347, CWE-320, CWE-330 |
| Suggested tools | frida, python (ecdsa), sagemath |

## Description

The app generates ECDSA signatures with a broken nonce source that reuses the per-signature nonce k across two messages. This is a real cryptographic break: from two signatures that share k (identical r) an attacker solves k = (z1-z2)/(s1-s2) and then the long-term private key d = (s1*k - z1)/r (mod n), with no access to the key. The module performs genuine P-256 ECDSA by hand, recovers d, and forges a signature on an attacker-chosen message that a real ECDSA verifier accepts under the victim public key. The secure path draws a fresh CSPRNG nonce per signature (distinct r), so no recovery is possible.

## Reproduce in the app

DVMA is the harness: open **Improper Signature Generation (ECDSA nonce reuse -> key recovery)** (`improper_signature_generation`) from the home index, tap the demo action, and read the on-screen evidence panel, which prints the concrete proof (leaked value, accepted replay, executed payload, or unauthorized result). Where a module provides a secure/hardened action, run it too and confirm the same attack is rejected. The published docs site renders a full step-by-step playbook for this module from the registry, including the optional on-device tooling path below.

## Expected tooling

- frida
- python (ecdsa)
- sagemath

## Standards mapping

- OWASP Mobile Top 10 (2024): M10
- OWASP MASVS: MASVS-CRYPTO-1, MASVS-CRYPTO-2
- OWASP MASWE: MASWE-0010
- OWASP MASTG (v2 tests): MASTG-TEST-0204
- CWE: CWE-347, CWE-320, CWE-330
