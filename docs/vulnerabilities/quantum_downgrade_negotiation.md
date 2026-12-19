# Silent Hybrid->Classical PQC Downgrade

> **Training only.** This is an intentional vulnerability. See the root README disclaimer.

| Field | Value |
|-------|-------|
| ID | `quantum_downgrade_negotiation` |
| Category | `quantum` |
| Difficulty | hard |
| OWASP Mobile Top 10 (2024) | M10 |
| MASVS | MASVS-CRYPTO-1, MASVS-NETWORK-1 |
| MASWE | MASWE-0008 |
| CWE | CWE-326, CWE-757 |
| Suggested tools | frida, frida-trace, mitmproxy |

## Description

The app advertises a hybrid X25519+ML-KEM-768 key exchange but silently drops to classical-only X25519 when the peer claims no PQC support. An on-path attacker forges that "PQC unsupported" response, strips the post-quantum half, and forces a quantum-vulnerable downgrade the user never sees. PQC that is present but not enforced is equivalent to no PQC against an active attacker.

## Exploit steps

1. Open **Silent Hybrid->Classical PQC Downgrade** and press the vulnerable action. The app offers the hybrid handshake, receives a forged "PQC unsupported" response, and silently negotiates classical P-256 with no fail-closed. The evidence panel records the downgrade.
2. Pull the artifact:

   ```
   # Android
   adb pull /sdcard/Android/data/com.dvma/files/dvma-artifacts/quantum_downgrade_negotiation.txt
   ```
3. On a real network this is an active-MITM strip: forge the capability response (e.g. via `mitmproxy`) and the client hands you a classical-only session while still believing it offered PQC.

## Secure comparison

- **Secure: fail-closed negotiation (real ML-KEM-768 via liboqs).** The hybrid offer is *mandatory*. When the PQC half is missing/stripped, the handshake is rejected rather than downgraded. The panel shows `REJECTED (hybrid required, fail closed)` with the real ML-KEM `agree=true`, and writes a durable `pqc-mlkem768-failclosed` artifact.

## Expected tooling

- frida
- frida-trace
- mitmproxy

## Standards mapping

- OWASP Mobile Top 10 (2024): M10
- OWASP MASVS: MASVS-CRYPTO-1, MASVS-NETWORK-1
- OWASP MASWE: MASWE-0008
- CWE: CWE-326, CWE-757
