# FIDO: URI Scheme Hijack

<!-- dvma:generated-stub -->
> **Training only.** This is an intentional vulnerability. See the root README disclaimer.

| Field | Value |
|-------|-------|
| ID | `fido_uri_scheme_hijack` |
| Category | `auth` |
| Difficulty | hard |
| OWASP Mobile Top 10 (2024) | M3 |
| MASVS | MASVS-AUTH-2, MASVS-PLATFORM-3 |
| MASWE | MASWE-0035 |
| CWE | CWE-939, CWE-927 |
| Suggested tools | frida, adb |

## Description

A security-key handoff routed through a custom URI scheme (FIDO:/) is resolved to whichever app claimed the scheme, with no check of handler identity, so a malicious app that also registers the scheme intercepts the assertion handoff (CVE-2024-9956 class). The vulnerable path dispatches to the first (attacker) claimant; the secure path resolves only to an OS-verified allowlisted handler and refuses any unverified claimant.

## Reproduce in the app

DVMA is the harness: open **FIDO: URI Scheme Hijack** (`fido_uri_scheme_hijack`) from the home index, tap the demo action, and read the on-screen evidence panel, which prints the concrete proof (leaked value, accepted replay, executed payload, or unauthorized result). Where a module provides a secure/hardened action, run it too and confirm the same attack is rejected. The published docs site renders a full step-by-step playbook for this module from the registry, including the optional on-device tooling path below.

## Expected tooling

- frida
- adb

## Standards mapping

- OWASP Mobile Top 10 (2024): M3
- OWASP MASVS: MASVS-AUTH-2, MASVS-PLATFORM-3
- OWASP MASWE: MASWE-0035
- CWE: CWE-939, CWE-927
