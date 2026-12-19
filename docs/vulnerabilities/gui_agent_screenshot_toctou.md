# GUI Agent Screenshot TOCTOU (observe->act frame swap)

<!-- dvma:generated-stub -->
> **Training only.** This is an intentional vulnerability. See the root README disclaimer.

| Field | Value |
|-------|-------|
| ID | `gui_agent_screenshot_toctou` |
| Category | `ai_mobile` |
| Difficulty | hard |
| OWASP Mobile Top 10 (2024) | M4 |
| OWASP LLM/GenAI Top 10 (2025) | LLM01 |
| OWASP Agentic AI Top 10 (2025) | ASI03 |
| MASVS | MASVS-PLATFORM-1, MASVS-CODE-4 |
| MASWE | MASWE-0040 |
| CWE | CWE-367, CWE-20, CWE-441 |
| Suggested tools | frida |

## Description

A mobile GUI agent observes a screenshot, decides, then re-reads a mutable frame buffer to act, so an attacker who swaps the on-screen content in the 50-500ms observe->act window (or hides a subliminal target the machine perceives but the user cannot) redirects the agent's action while staying visually indistinguishable (arXiv 2607.00333 A1 subliminal visual injection / A4 screenshot tampering).

## Reproduce in the app

DVMA is the harness: open **GUI Agent Screenshot TOCTOU (observe->act frame swap)** (`gui_agent_screenshot_toctou`) from the home index, tap the demo action, and read the on-screen evidence panel, which prints the concrete proof (leaked value, accepted replay, executed payload, or unauthorized result). Where a module provides a secure/hardened action, run it too and confirm the same attack is rejected. The published docs site renders a full step-by-step playbook for this module from the registry, including the optional on-device tooling path below.

## Expected tooling

- frida

## Standards mapping

- OWASP Mobile Top 10 (2024): M4
- OWASP Top 10 for LLM/GenAI Applications (2025): LLM01
- OWASP Top 10 for Agentic AI Applications (2025): ASI03
- OWASP MASVS: MASVS-PLATFORM-1, MASVS-CODE-4
- OWASP MASWE: MASWE-0040
- CWE: CWE-367, CWE-20, CWE-441
