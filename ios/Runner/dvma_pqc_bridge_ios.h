// DVMA iOS real post-quantum crypto bridge - FOR AUTHORIZED TRAINING USE.
//
// Thin, first-party C shim over the liboqs xcframework (ios/third_party/
// liboqs.xcframework), the open-quantum-safe reference implementation of the
// NIST PQC standards. Parity with the Android JNI shim (dvma_pqc_bridge.c):
// REAL ML-KEM-768 (FIPS 203) and ML-DSA-65 (FIPS 204). The Swift side
// (DvmaNativeProbes) calls these and feeds the dvma/pqc MethodChannel.
//
// Buffers are caller-allocated to the sizes reported by the *_lengths()
// helpers; each call returns 0 on success, non-zero on failure.

#ifndef DVMA_PQC_BRIDGE_IOS_H
#define DVMA_PQC_BRIDGE_IOS_H

#include <stddef.h>
#include <stdint.h>

// Report the byte lengths ML-KEM-768 uses (public key, secret key, ciphertext,
// shared secret). Lets Swift size its buffers without hardcoding constants.
int dvma_mlkem_lengths(size_t *pk, size_t *sk, size_t *ct, size_t *ss);

// Report the byte lengths ML-DSA-65 uses (public key, secret key, max sig).
int dvma_mldsa_lengths(size_t *pk, size_t *sk, size_t *sig_max);

// ML-KEM-768 (FIPS 203)
int dvma_mlkem_keypair(uint8_t *pk, uint8_t *sk);
int dvma_mlkem_encaps(const uint8_t *pk, uint8_t *ct, uint8_t *ss);
int dvma_mlkem_decaps(const uint8_t *ct, const uint8_t *sk, uint8_t *ss);

// ML-DSA-65 (FIPS 204)
int dvma_mldsa_keypair(uint8_t *pk, uint8_t *sk);
// On success *sig_len is set to the real signature length written to sig.
int dvma_mldsa_sign(const uint8_t *msg, size_t msg_len, const uint8_t *sk,
                    uint8_t *sig, size_t *sig_len);
int dvma_mldsa_verify(const uint8_t *msg, size_t msg_len, const uint8_t *sig,
                      size_t sig_len, const uint8_t *pk);

#endif /* DVMA_PQC_BRIDGE_IOS_H */
