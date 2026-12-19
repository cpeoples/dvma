# Quantum-Vulnerable Key Establishment (no ML-KEM / hybrid)

> **Training only.** This is an intentional vulnerability. See the root README disclaimer.

| Field | Value |
|-------|-------|
| ID | `quantum_vulnerable_key_exchange` |
| Category | `quantum` |
| Difficulty | medium |
| OWASP Mobile Top 10 (2024) | M10 |
| MASVS | MASVS-CRYPTO-1 |
| MASWE | MASWE-0007 |
| CWE | CWE-327, CWE-326 |
| Suggested tools | frida, frida-trace, r2, MobSF |

## Description

Session keys are established with classical elliptic-curve Diffie-Hellman (P-256) only, with no ML-KEM (FIPS 203) or hybrid fallback. ECDH rests on the elliptic-curve discrete-log assumption, which a cryptographically relevant quantum computer (CRQC) breaks via Shor's algorithm, so a handshake recorded today is decryptable once such a machine exists (harvest-now-decrypt-later). NowSecure's 2026 analysis of 136,000+ apps found 97% ship no post-quantum cryptography at all.

## Exploit steps

1. Open **Quantum-Vulnerable Key Establishment** and press **Vulnerable: classical ECDH (P-256)**. The app runs a *real* P-256 ECDH (PointyCastle) and records the agreed shared secret plus the handshake transcript (both public keys). The evidence panel prints the 32-byte shared secret and notes `pqc protected : false`.
2. Pull the real artifact to confirm it is genuine on-device output, not a boolean:

   ```
   # Android
   adb pull /sdcard/Android/data/com.dvma/files/dvma-artifacts/quantum_vulnerable_key_exchange.txt

   # iOS (jailbroken, over SSH): the app container under
   #   /private/var/mobile/Containers/Data/Application/<UUID>/Documents/dvma-artifacts/
   ```
3. The recorded transcript is the harvest: an attacker who captures these public keys today recovers the session key the moment a CRQC can solve ECDLP. There is no ML-KEM/hybrid layer to protect it.

## Secure comparison (two real PQC providers)

The module exposes two quantum-safe paths over the same operation, both producing genuine on-device output:

- **Secure: real ML-KEM-768 (liboqs).** Portable FIPS 203 key encapsulation via the vendored `liboqs` binding (Android NDK/JNI; iOS `liboqs.xcframework` + C shim). Works on iOS 15+ / all supported Android. The panel shows `both sides agree: true`, proving keypair → encapsulate → decapsulate derived the *same* shared secret. Verified on a physical device: public key 1184 bytes, 32-byte shared secret, `agree=true`.
- **OS-native: ML-KEM-768 (Apple CryptoKit, iOS 26+).** Apple's own `MLKEM768`, zero third-party code. On iOS < 26 it reports exactly why it is unavailable rather than faking a result (use the liboqs path there). This is the "the platform now gives you PQC for free, yet 97% of apps still ship none" comparison.

Both secure paths also write a durable `pqc-mlkem768` / `pqc-mlkem768-cryptokit` artifact, so the PQC proof survives in the container file (not only in os_log).

## Expected tooling

- frida
- frida-trace
- r2
- MobSF

## Standards mapping

- OWASP Mobile Top 10 (2024): M10
- OWASP MASVS: MASVS-CRYPTO-1
- OWASP MASWE: MASWE-0007
- CWE: CWE-327, CWE-326
