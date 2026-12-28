# Certificate Transparency Not Enforced

<!-- dvma:generated-stub -->
> **Training only.** This is an intentional vulnerability. See the root README disclaimer.

| Field | Value |
|-------|-------|
| ID | `certificate_transparency_not_enforced` |
| Category | `network` |
| Difficulty | medium |
| OWASP Mobile Top 10 (2024) | M5 |
| MASVS | MASVS-NETWORK-2 |
| MASWE | MASWE-0028 |
| MASTG (v2 tests) | MASTG-TEST-0244 |
| CWE | CWE-295 |
| Suggested tools | mitmproxy, Burp Suite, openssl |

## Description

The app opts out of Certificate Transparency (no SCT requirement) for its endpoints, so a mis-issued certificate that was never publicly logged is accepted with no signal. Android 17 turns CT on by default for apps targeting API 36; opting a domain out removes the one control that would surface an unlogged mis-issuance. Honest caveat: CT is detection/monitoring, it fails open against an attacker who logs their own rogue cert, so it complements - not replaces - a narrow trust anchor.

## Reproduce in the app

DVMA is the harness: open **Certificate Transparency Not Enforced** (`certificate_transparency_not_enforced`) from the home index, tap the demo action, and read the on-screen evidence panel, which prints the concrete proof (leaked value, accepted replay, executed payload, or unauthorized result). Where a module provides a secure/hardened action, run it too and confirm the same attack is rejected. The published docs site renders a full step-by-step playbook for this module from the registry, including the optional on-device tooling path below.

## Expected tooling

- mitmproxy
- Burp Suite
- openssl

## Standards mapping

- OWASP Mobile Top 10 (2024): M5
- OWASP MASVS: MASVS-NETWORK-2
- OWASP MASWE: MASWE-0028
- OWASP MASTG (v2 tests): MASTG-TEST-0244
- CWE: CWE-295
