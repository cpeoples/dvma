# Over-Broad / Cross-Signed Trust Anchor

<!-- dvma:generated-stub -->
> **Training only.** This is an intentional vulnerability. See the root README disclaimer.

| Field | Value |
|-------|-------|
| ID | `overbroad_trust_anchor_pinning` |
| Category | `network` |
| Difficulty | hard |
| OWASP Mobile Top 10 (2024) | M5 |
| MASVS | MASVS-NETWORK-2 |
| MASWE | MASWE-0028 |
| MASTG (v2 tests) | MASTG-TEST-0244, MASTG-TEST-0242 |
| CWE | CWE-295, CWE-296 |
| Suggested tools | mitmproxy, Burp Suite, testssl.sh, openssl |

## Description

The app DOES pin, but pins an over-broad set of root CAs (or a widely cross-signed root) instead of its one vetted anchor, so a rogue leaf that chains back to any pinned root is accepted. This is the eMudhra lesson: a CA whose single-byte private keys were derivable, cross-signed by a major CA, was implicitly trusted by apps that trusted the broad root store. Distinct from "no pinning" (ssl_pinning_bypass) and "accept-all" (accept_all_trust_manager): here the pin set itself is the flaw.

## Reproduce in the app

DVMA is the harness: open **Over-Broad / Cross-Signed Trust Anchor** (`overbroad_trust_anchor_pinning`) from the home index, tap the demo action, and read the on-screen evidence panel, which prints the concrete proof (leaked value, accepted replay, executed payload, or unauthorized result). Where a module provides a secure/hardened action, run it too and confirm the same attack is rejected. The published docs site renders a full step-by-step playbook for this module from the registry, including the optional on-device tooling path below.

## Expected tooling

- mitmproxy
- Burp Suite
- testssl.sh
- openssl

## Standards mapping

- OWASP Mobile Top 10 (2024): M5
- OWASP MASVS: MASVS-NETWORK-2
- OWASP MASWE: MASWE-0028
- OWASP MASTG (v2 tests): MASTG-TEST-0244, MASTG-TEST-0242
- CWE: CWE-295, CWE-296
