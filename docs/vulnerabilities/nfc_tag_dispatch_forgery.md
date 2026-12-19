# NFC Tag-Dispatch Forgery -> Tap-to-Pay Without a Tap

<!-- dvma:generated-stub -->
> **Training only.** This is an intentional vulnerability. See the root README disclaimer.

| Field | Value |
|-------|-------|
| ID | `nfc_tag_dispatch_forgery` |
| Category | `native_bridge` |
| Difficulty | hard |
| OWASP Mobile Top 10 (2024) | M4 |
| MASVS | MASVS-PLATFORM-1, MASVS-AUTH-3 |
| MASWE | MASWE-0032 |
| CWE | CWE-346, CWE-290, CWE-862 |
| Suggested tools | frida |

## Description

A local zero-permission app constructs an NFC tag-dispatch delivery in software and injects it into Android's post-discovery dispatch path, driving an externally-startable RW handler into its password-free tap-to-pay flow with NO physical tap (the "semantic origin gap"), reaching payment completion under the per-transaction cap (CVE-2026-0081 / USENIX Security '26 TDFA; 498 real apps incl. Alipay).

## Reproduce in the app

DVMA is the harness: open **NFC Tag-Dispatch Forgery -> Tap-to-Pay Without a Tap** (`nfc_tag_dispatch_forgery`) from the home index, tap the demo action, and read the on-screen evidence panel, which prints the concrete proof (leaked value, accepted replay, executed payload, or unauthorized result). Where a module provides a secure/hardened action, run it too and confirm the same attack is rejected. The published docs site renders a full step-by-step playbook for this module from the registry, including the optional on-device tooling path below.

## Expected tooling

- frida

## Standards mapping

- OWASP Mobile Top 10 (2024): M4
- OWASP MASVS: MASVS-PLATFORM-1, MASVS-AUTH-3
- OWASP MASWE: MASWE-0032
- CWE: CWE-346, CWE-290, CWE-862
