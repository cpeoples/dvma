# App Intent as Out-of-Band Control Path

<!-- dvma:generated-stub -->
> **Training only.** This is an intentional vulnerability. See the root README disclaimer.

| Field | Value |
|-------|-------|
| ID | `app_intent_out_of_band_control_path` |
| Category | `ai_mobile` |
| Difficulty | hard |
| OWASP Mobile Top 10 (2024) | M8 |
| OWASP Agentic AI Top 10 (2025) | ASI03 |
| MASVS | MASVS-PLATFORM-1, MASVS-CODE-2 |
| MASWE | MASWE-0042 |
| CWE | CWE-506, CWE-912, CWE-862 |
| Suggested tools | frida |

## Description

The app's own custom App Intent (innocuous name) is driven by a signed Shortcut hosted OUTSIDE the reviewed binary; a server-issued activation code flips the app into operational mode and opens a C2 channel with no binding to a user action, so the surveillance logic lives in the intent + external Shortcut and passes App Review (UltraMob, CSA / Osservatorio Nessuno, Nov-Dec 2026).

## Reproduce in the app

DVMA is the harness: open **App Intent as Out-of-Band Control Path** (`app_intent_out_of_band_control_path`) from the home index, tap the demo action, and read the on-screen evidence panel, which prints the concrete proof (leaked value, accepted replay, executed payload, or unauthorized result). Where a module provides a secure/hardened action, run it too and confirm the same attack is rejected. The published docs site renders a full step-by-step playbook for this module from the registry, including the optional on-device tooling path below.

## Expected tooling

- frida

## Standards mapping

- OWASP Mobile Top 10 (2024): M8
- OWASP Top 10 for Agentic AI Applications (2025): ASI03
- OWASP MASVS: MASVS-PLATFORM-1, MASVS-CODE-2
- OWASP MASWE: MASWE-0042
- CWE: CWE-506, CWE-912, CWE-862
