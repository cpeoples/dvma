# Sensitive Data Leaked via Accessibility Services

<!-- dvma:generated-stub -->
> **Training only.** This is an intentional vulnerability. See the root README disclaimer.

| Field | Value |
|-------|-------|
| ID | `accessibility_service_data_exfiltration` |
| Category | `ai_mobile` |
| Difficulty | medium |
| OWASP Mobile Top 10 (2024) | M6 |
| MASVS | MASVS-PRIVACY-1, MASVS-PLATFORM-1 |
| MASWE | MASWE-0067 |
| CWE | CWE-200, CWE-359, CWE-250 |
| Suggested tools |  |

## Description

An accessibility service granted BIND_ACCESSIBILITY_SERVICE harvests AccessibilityNodeInfo text from ALL on-screen apps, including password fields and other apps' content (OTPs), and exfiltrates it: the keylogger-style abuse OWASP MASWE v1.0 added as "Sensitive Data Leaked via Accessibility Services" (distinct from a11y-tree prompt injection; here the tree is a data-exfil SOURCE).

## Reproduce in the app

DVMA is the harness: open **Sensitive Data Leaked via Accessibility Services** (`accessibility_service_data_exfiltration`) from the home index, tap the demo action, and read the on-screen evidence panel, which prints the concrete proof (leaked value, accepted replay, executed payload, or unauthorized result). Where a module provides a secure/hardened action, run it too and confirm the same attack is rejected. The published docs site renders a full step-by-step playbook for this module from the registry, including the optional on-device tooling path below.

## Expected tooling



## Standards mapping

- OWASP Mobile Top 10 (2024): M6
- OWASP MASVS: MASVS-PRIVACY-1, MASVS-PLATFORM-1
- OWASP MASWE: MASWE-0067
- CWE: CWE-200, CWE-359, CWE-250
