# Agent Permission-Transitive Exposure (OS agent confused deputy)

<!-- dvma:generated-stub -->
> **Training only.** This is an intentional vulnerability. See the root README disclaimer.

| Field | Value |
|-------|-------|
| ID | `agent_permission_transitive_exposure` |
| Category | `ai_mobile` |
| Difficulty | hard |
| OWASP Mobile Top 10 (2024) | M3 |
| OWASP LLM/GenAI Top 10 (2025) | LLM06 |
| OWASP Agentic AI Top 10 (2025) | ASI03 |
| MASVS | MASVS-AUTH-3, MASVS-PLATFORM-1 |
| MASWE | MASWE-0032 |
| CWE | CWE-862, CWE-441, CWE-266 |
| Suggested tools | frida |

## Description

A privileged OS agent (Android AppFunctions runtime / iOS App Intents + Siri) invokes a provider's exposed function on behalf of a low-privilege app; the vulnerable provider authorizes on "the caller is the trusted agent" and returns sensitive data without checking the ORIGINATING app's permission, so a low-privilege app reads high-value data transitively across the OS-enforced boundary (IMDEA "The Agent in the Middle", validated on Galaxy S26 / Pixel 10 Pro).

## Reproduce in the app

DVMA is the harness: open **Agent Permission-Transitive Exposure (OS agent confused deputy)** (`agent_permission_transitive_exposure`) from the home index, tap the demo action, and read the on-screen evidence panel, which prints the concrete proof (leaked value, accepted replay, executed payload, or unauthorized result). Where a module provides a secure/hardened action, run it too and confirm the same attack is rejected. The published docs site renders a full step-by-step playbook for this module from the registry, including the optional on-device tooling path below.

## Expected tooling

- frida

## Standards mapping

- OWASP Mobile Top 10 (2024): M3
- OWASP Top 10 for LLM/GenAI Applications (2025): LLM06
- OWASP Top 10 for Agentic AI Applications (2025): ASI03
- OWASP MASVS: MASVS-AUTH-3, MASVS-PLATFORM-1
- OWASP MASWE: MASWE-0032
- CWE: CWE-862, CWE-441, CWE-266
