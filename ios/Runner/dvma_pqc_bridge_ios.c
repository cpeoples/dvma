// DVMA iOS real post-quantum crypto bridge - FOR AUTHORIZED TRAINING USE.
// Implementation over the liboqs xcframework. See dvma_pqc_bridge_ios.h.

#include "dvma_pqc_bridge_ios.h"

#include <oqs/oqs.h>

int dvma_mlkem_lengths(size_t *pk, size_t *sk, size_t *ct, size_t *ss) {
    OQS_KEM *kem = OQS_KEM_new(OQS_KEM_alg_ml_kem_768);
    if (!kem) return 1;
    if (pk) *pk = kem->length_public_key;
    if (sk) *sk = kem->length_secret_key;
    if (ct) *ct = kem->length_ciphertext;
    if (ss) *ss = kem->length_shared_secret;
    OQS_KEM_free(kem);
    return 0;
}

int dvma_mldsa_lengths(size_t *pk, size_t *sk, size_t *sig_max) {
    OQS_SIG *sig = OQS_SIG_new(OQS_SIG_alg_ml_dsa_65);
    if (!sig) return 1;
    if (pk) *pk = sig->length_public_key;
    if (sk) *sk = sig->length_secret_key;
    if (sig_max) *sig_max = sig->length_signature;
    OQS_SIG_free(sig);
    return 0;
}

int dvma_mlkem_keypair(uint8_t *pk, uint8_t *sk) {
    OQS_KEM *kem = OQS_KEM_new(OQS_KEM_alg_ml_kem_768);
    if (!kem) return 1;
    int rc = OQS_KEM_keypair(kem, pk, sk) == OQS_SUCCESS ? 0 : 2;
    OQS_KEM_free(kem);
    return rc;
}

int dvma_mlkem_encaps(const uint8_t *pk, uint8_t *ct, uint8_t *ss) {
    OQS_KEM *kem = OQS_KEM_new(OQS_KEM_alg_ml_kem_768);
    if (!kem) return 1;
    int rc = OQS_KEM_encaps(kem, ct, ss, pk) == OQS_SUCCESS ? 0 : 2;
    OQS_KEM_free(kem);
    return rc;
}

int dvma_mlkem_decaps(const uint8_t *ct, const uint8_t *sk, uint8_t *ss) {
    OQS_KEM *kem = OQS_KEM_new(OQS_KEM_alg_ml_kem_768);
    if (!kem) return 1;
    int rc = OQS_KEM_decaps(kem, ss, ct, sk) == OQS_SUCCESS ? 0 : 2;
    OQS_KEM_free(kem);
    return rc;
}

int dvma_mldsa_keypair(uint8_t *pk, uint8_t *sk) {
    OQS_SIG *sig = OQS_SIG_new(OQS_SIG_alg_ml_dsa_65);
    if (!sig) return 1;
    int rc = OQS_SIG_keypair(sig, pk, sk) == OQS_SUCCESS ? 0 : 2;
    OQS_SIG_free(sig);
    return rc;
}

int dvma_mldsa_sign(const uint8_t *msg, size_t msg_len, const uint8_t *sk,
                    uint8_t *sig_out, size_t *sig_len) {
    OQS_SIG *sig = OQS_SIG_new(OQS_SIG_alg_ml_dsa_65);
    if (!sig) return 1;
    int rc = OQS_SIG_sign(sig, sig_out, sig_len, msg, msg_len, sk) == OQS_SUCCESS
                 ? 0
                 : 2;
    OQS_SIG_free(sig);
    return rc;
}

int dvma_mldsa_verify(const uint8_t *msg, size_t msg_len, const uint8_t *sig_in,
                      size_t sig_len, const uint8_t *pk) {
    OQS_SIG *sig = OQS_SIG_new(OQS_SIG_alg_ml_dsa_65);
    if (!sig) return 1;
    int rc = OQS_SIG_verify(sig, msg, msg_len, sig_in, sig_len, pk) == OQS_SUCCESS
                 ? 0
                 : 2;
    OQS_SIG_free(sig);
    return rc;
}
