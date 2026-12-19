# Quantum-Forgeable Signature (RSA/ECDSA, no ML-DSA)

> **Training only.** This is an intentional vulnerability. See the root README disclaimer.

| Field | Value |
|-------|-------|
| ID | `quantum_vulnerable_signature` |
| Category | `quantum` |
| Difficulty | medium |
| OWASP Mobile Top 10 (2024) | M10 |
| MASVS | MASVS-CRYPTO-1 |
| MASWE | MASWE-0007 |
| CWE | CWE-327 |
| Suggested tools | frida, r2, openssl |

## Description

An update/payload is authenticated with a classical RSA-2048/SHA-256 signature only, with no ML-DSA (FIPS 204) alternative. RSA signing rests on integer factorization, which a cryptographically relevant quantum computer (CRQC) breaks via Shor's algorithm, so once such a machine exists an attacker could forge a valid signature and defeat code/update integrity. This is the *trust* axis of the quantum threat (distinct from the *confidentiality* axis in the key-exchange modules).

## Exploit steps

1. Open **Quantum-Forgeable Signature** and press **Vulnerable: classical RSA-2048 signature**. The app produces a *real* RSA-2048/SHA-256 signature (PointyCastle) over the sample payload and verifies it. The evidence panel shows a 256-byte signature, `verifies : true`, `pqc protected : false`.
2. Pull the artifact to confirm it is genuine:

   ```
   # Android
   adb pull /sdcard/Android/data/com.dvma/files/dvma-artifacts/quantum_vulnerable_signature.txt
   ```
3. The signature's security reduces to factoring the RSA modulus. A CRQC forges an equally valid signature, so update/code integrity that relies on this alone is defeated post-Q-Day.

## Secure comparison (two real PQC providers)

- **Secure: real ML-DSA-65 (liboqs).** Portable FIPS 204 sign + verify via the `liboqs` binding. The panel reports `verifies : true` and `tampered accepted : false` (flipping one message byte makes verification fail), proving the signature binds to the content. Verified on a physical device: public key 1952 bytes.
- **OS-native: ML-DSA-65 (Apple CryptoKit, iOS 26+).** Apple's own `MLDSA65`; on iOS < 26 it reports why it is unavailable instead of faking a result.

Both secure paths write a durable `pqc-mldsa65` / `pqc-mldsa65-cryptokit` artifact.

## Expected tooling

- frida
- r2
- openssl

## Standards mapping

- OWASP Mobile Top 10 (2024): M10
- OWASP MASVS: MASVS-CRYPTO-1
- OWASP MASWE: MASWE-0007
- CWE: CWE-327
