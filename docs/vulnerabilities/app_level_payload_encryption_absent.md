# No Application-Level Payload Encryption

<!-- dvma:generated-stub -->
> **Training only.** This is an intentional vulnerability. See the root README disclaimer.

| Field | Value |
|-------|-------|
| ID | `app_level_payload_encryption_absent` |
| Category | `resilience` |
| Difficulty | medium |
| OWASP Mobile Top 10 (2024) | M7 |
| MASVS | MASVS-NETWORK-1, MASVS-CRYPTO-2 |
| MASWE | MASWE-0062 |
| MASTG (v2 tests) | MASTG-TEST-0235 |
| CWE | CWE-319, CWE-311 |
| Suggested tools | mitmproxy, Burp Suite |

## Description

The app sends a sensitive payload relying only on TLS, so anyone who terminates TLS (a corporate MITM proxy, an interception CA, a compromised CDN edge, a logging middlebox) reads the body verbatim. The vulnerable path shows the literal plaintext an on-path observer logs after TLS termination. The secure path wraps the payload in a real AES-256-GCM application-layer envelope under a key shared out of band with the backend, so the observer sees only ciphertext, the backend decrypts it, and any tamper is rejected by the GCM tag.

## Reproduce in the app

DVMA is the harness: open **No Application-Level Payload Encryption** (`app_level_payload_encryption_absent`) from the home index, tap the demo action, and read the on-screen evidence panel, which prints the concrete proof (leaked value, accepted replay, executed payload, or unauthorized result). Where a module provides a secure/hardened action, run it too and confirm the same attack is rejected. The published docs site renders a full step-by-step playbook for this module from the registry, including the optional on-device tooling path below.

## Expected tooling

- mitmproxy
- Burp Suite

## Standards mapping

- OWASP Mobile Top 10 (2024): M7
- OWASP MASVS: MASVS-NETWORK-1, MASVS-CRYPTO-2
- OWASP MASWE: MASWE-0062
- OWASP MASTG (v2 tests): MASTG-TEST-0235
- CWE: CWE-319, CWE-311
