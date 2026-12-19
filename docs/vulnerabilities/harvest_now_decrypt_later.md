# Harvest-Now-Decrypt-Later (long-lived secret, classical KEM)

> **Training only.** This is an intentional vulnerability. See the root README disclaimer.

| Field | Value |
|-------|-------|
| ID | `harvest_now_decrypt_later` |
| Category | `quantum` |
| Difficulty | medium |
| OWASP Mobile Top 10 (2024) | M10 |
| MASVS | MASVS-CRYPTO-1, MASVS-CRYPTO-2 |
| MASWE | MASWE-0007 |
| CWE | CWE-326, CWE-327 |
| Suggested tools | frida, r2, MobSF |

## Description

A long-shelf-life secret (health / financial / identity data, confidential for decades) is sealed with real AES-256-GCM, but the AES content key is wrapped with classical RSA-OAEP and no post-quantum KEM. The content cipher is quantum-safe; the *key that unlocks it* is not. An attacker who captures the blob today decrypts it the moment a cryptographically relevant quantum computer (CRQC) breaks the RSA key wrap (harvest-now-decrypt-later).

## Exploit steps

1. Open **Harvest-Now-Decrypt-Later** and press the vulnerable action. The app seals a real secret with AES-256-GCM and wraps the content key with RSA-OAEP. The evidence panel shows the sealed blob and the RSA-wrapped key.
2. Pull the artifact:

   ```
   # Android
   adb pull /sdcard/Android/data/com.dvma/files/dvma-artifacts/harvest_now_decrypt_later.txt
   ```
3. The captured blob is confidential only as long as RSA holds. Because the data must stay secret for decades, "store now, decrypt after Q-Day" is a live threat today; the AES layer does not help once the wrapped key is recovered.

## Secure comparison

- **Secure: real ML-KEM-768 key wrap (liboqs).** The content key is encapsulated with FIPS 203 ML-KEM-768 instead of RSA-OAEP, so the captured blob stays confidential beyond Q-Day. The panel reports the encapsulated secret and `pqc protected : true`; a durable `pqc-mlkem768-keywrap` artifact is written.

## Expected tooling

- frida
- r2
- MobSF

## Standards mapping

- OWASP Mobile Top 10 (2024): M10
- OWASP MASVS: MASVS-CRYPTO-1, MASVS-CRYPTO-2
- OWASP MASWE: MASWE-0007
- CWE: CWE-326, CWE-327
