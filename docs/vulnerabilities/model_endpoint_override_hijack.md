# Model Endpoint Override Hijack

<!-- dvma:generated-stub -->
> **Training only.** This is an intentional vulnerability. See the root README disclaimer.

| Field | Value |
|-------|-------|
| ID | `model_endpoint_override_hijack` |
| Category | `ai_ml` |
| Difficulty | medium |
| OWASP Mobile Top 10 (2024) | M4 |
| OWASP LLM/GenAI Top 10 (2025) | LLM03 |
| MASVS | MASVS-NETWORK-1, MASVS-CODE-4 |
| MASWE | MASWE-0048 |
| MASTG (v2 tests) | MASTG-TEST-0233 |
| CWE | CWE-349, CWE-494 |
| Suggested tools | mitmproxy, adb |

## Description

The LLM endpoint can be redirected at runtime via a deep link, pointing the app at an attacker-controlled model.

## Reproduce in the app

DVMA is the harness: open **Model Endpoint Override Hijack** (`model_endpoint_override_hijack`) from the home index, tap the demo action, and read the on-screen evidence panel, which prints the concrete proof (leaked value, accepted replay, executed payload, or unauthorized result). Where a module provides a secure/hardened action, run it too and confirm the same attack is rejected. The published docs site renders a full step-by-step playbook for this module from the registry, including the optional on-device tooling path below.

## Expected tooling

- mitmproxy
- adb

## Standards mapping

- OWASP Mobile Top 10 (2024): M4
- OWASP Top 10 for LLM/GenAI Applications (2025): LLM03
- OWASP MASVS: MASVS-NETWORK-1, MASVS-CODE-4
- OWASP MASWE: MASWE-0048
- OWASP MASTG (v2 tests): MASTG-TEST-0233
- CWE: CWE-349, CWE-494
