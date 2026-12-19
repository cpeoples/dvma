# Agent Host-Side Command Injection (model text -> host shell)

<!-- dvma:generated-stub -->
> **Training only.** This is an intentional vulnerability. See the root README disclaimer.

| Field | Value |
|-------|-------|
| ID | `agent_host_side_command_injection` |
| Category | `ai_mobile` |
| Difficulty | hard |
| OWASP Mobile Top 10 (2024) | M4 |
| OWASP LLM/GenAI Top 10 (2025) | LLM06 |
| OWASP Agentic AI Top 10 (2025) | ASI03 |
| MASVS | MASVS-CODE-4, MASVS-PLATFORM-1 |
| MASWE | MASWE-0050 |
| CWE | CWE-78, CWE-77, CWE-88 |
| Suggested tools | frida, objection |

## Description

A split-architecture mobile agent concatenates model/VLM-derived text into a shell string and runs it with a real shell (shell=True / execSync(string)), so a command separator in the attacker-influenced text runs a second attacker-chosen command; a standalone `&` bypasses the common denylist (arXiv 2607.00333 A7 host-side command injection; claude-in-mobile system_shell bypass; CVE-2026-35394 mobile-mcp arbitrary intent).

## Device -> host trust-boundary note (no theater)

In the cited research the orchestrator runs on the developer's **host workstation** and issues device commands over `adb`; the injected metacharacters therefore execute on that host, escalating from the sandboxed Android device to the controller. DVMA runs **on the device**, so this reproduction executes the injected command in the **app's own process sandbox** rather than on a separate host. What is faithfully reproduced, with no mocking, is the exact vulnerable primitive and its bypass:

- the orchestrator builds a command by **string concatenation** of attacker-influenced text and hands the whole string to a **real shell** (`sh -c`), exactly like `subprocess.run(..., shell=True)` / `execSync(string)`;
- the vulnerable gate is claude-in-mobile v3.10.2's actual denylist, which **misses a standalone `&`**;
- the injected tail (`& touch <proof>`) **really executes** and creates a real file on disk; the evidence is that artifact existing;
- the secure path uses **argv execution** (no shell; the `execFileSync(cmd, args)` fix in v3.10.3), so the metacharacters are inert literal data.

Only the *owner of the shell process* differs (app sandbox vs. host controller); the injection, the denylist bypass, and the real command execution are identical. Treat the finding as "unsanitized model/VLM text reaches a real shell", which is the class the researchers escalate to host RCE.

## Reproduce in the app

DVMA is the harness: open **Agent Host-Side Command Injection (model text -> host shell)** (`agent_host_side_command_injection`) from the home index, tap the demo action, and read the on-screen evidence panel, which prints the concrete proof (leaked value, accepted replay, executed payload, or unauthorized result). Where a module provides a secure/hardened action, run it too and confirm the same attack is rejected. The published docs site renders a full step-by-step playbook for this module from the registry, including the optional on-device tooling path below.

## Expected tooling

- frida
- objection

## Standards mapping

- OWASP Mobile Top 10 (2024): M4
- OWASP Top 10 for LLM/GenAI Applications (2025): LLM06
- OWASP Top 10 for Agentic AI Applications (2025): ASI03
- OWASP MASVS: MASVS-CODE-4, MASVS-PLATFORM-1
- OWASP MASWE: MASWE-0050
- CWE: CWE-78, CWE-77, CWE-88
