// DVMA real post-quantum crypto bridge - FOR AUTHORIZED SECURITY-TRAINING USE.
//
// Thin, first-party JNI shim over liboqs (open-quantum-safe), the reference
// implementation of the NIST PQC standards. This is the SECURE comparison path
// for the `quantum` training modules: it runs REAL ML-KEM-768 (FIPS 203) key
// encapsulation and REAL ML-DSA-65 (FIPS 204) signatures on-device. Nothing
// here is simulated: the shared secrets, ciphertexts, and signatures are
// produced by liboqs.
//
// The liboqs source itself is vendored as a git submodule under
// third_party/liboqs and compiled by CMake (see CMakeLists.txt). This file only
// marshals bytes between the JVM and liboqs' C API.

#include <jni.h>
#include <stdlib.h>
#include <string.h>
#include <oqs/oqs.h>

// --- helpers ---------------------------------------------------------------

static jbyteArray to_jbytes(JNIEnv *env, const uint8_t *buf, size_t len) {
    jbyteArray out = (*env)->NewByteArray(env, (jsize) len);
    if (out == NULL) return NULL;
    (*env)->SetByteArrayRegion(env, out, 0, (jsize) len, (const jbyte *) buf);
    return out;
}

// Build a Java Object[] of byte[] results so one JNI call can return the
// multiple artifacts an encapsulation/keygen produces (e.g. {public, secret}).
static jobjectArray pack(JNIEnv *env, jbyteArray a, jbyteArray b) {
    jclass cls = (*env)->FindClass(env, "[B");
    jobjectArray arr = (*env)->NewObjectArray(env, 2, cls, NULL);
    (*env)->SetObjectArrayElement(env, arr, 0, a);
    (*env)->SetObjectArrayElement(env, arr, 1, b);
    return arr;
}

// --- ML-KEM-768 (FIPS 203) -------------------------------------------------

// keypair() -> {public_key, secret_key}
JNIEXPORT jobjectArray JNICALL
Java_com_dvma_PqcBridge_mlKemKeypair(JNIEnv *env, jclass clazz) {
    OQS_KEM *kem = OQS_KEM_new(OQS_KEM_alg_ml_kem_768);
    if (kem == NULL) return NULL;

    uint8_t *pk = malloc(kem->length_public_key);
    uint8_t *sk = malloc(kem->length_secret_key);
    jobjectArray result = NULL;

    if (pk && sk && OQS_KEM_keypair(kem, pk, sk) == OQS_SUCCESS) {
        jbyteArray jpk = to_jbytes(env, pk, kem->length_public_key);
        jbyteArray jsk = to_jbytes(env, sk, kem->length_secret_key);
        result = pack(env, jpk, jsk);
    }

    if (sk) OQS_MEM_secure_free(sk, kem->length_secret_key);
    free(pk);
    OQS_KEM_free(kem);
    return result;
}

// encaps(public_key) -> {ciphertext, shared_secret}
JNIEXPORT jobjectArray JNICALL
Java_com_dvma_PqcBridge_mlKemEncaps(JNIEnv *env, jclass clazz, jbyteArray jpk) {
    OQS_KEM *kem = OQS_KEM_new(OQS_KEM_alg_ml_kem_768);
    if (kem == NULL) return NULL;

    jbyte *pk = (*env)->GetByteArrayElements(env, jpk, NULL);
    uint8_t *ct = malloc(kem->length_ciphertext);
    uint8_t *ss = malloc(kem->length_shared_secret);
    jobjectArray result = NULL;

    if (pk && ct && ss &&
        OQS_KEM_encaps(kem, ct, ss, (const uint8_t *) pk) == OQS_SUCCESS) {
        jbyteArray jct = to_jbytes(env, ct, kem->length_ciphertext);
        jbyteArray jss = to_jbytes(env, ss, kem->length_shared_secret);
        result = pack(env, jct, jss);
    }

    if (ss) OQS_MEM_secure_free(ss, kem->length_shared_secret);
    free(ct);
    if (pk) (*env)->ReleaseByteArrayElements(env, jpk, pk, JNI_ABORT);
    OQS_KEM_free(kem);
    return result;
}

// decaps(ciphertext, secret_key) -> shared_secret
JNIEXPORT jbyteArray JNICALL
Java_com_dvma_PqcBridge_mlKemDecaps(JNIEnv *env, jclass clazz, jbyteArray jct,
                                    jbyteArray jsk) {
    OQS_KEM *kem = OQS_KEM_new(OQS_KEM_alg_ml_kem_768);
    if (kem == NULL) return NULL;

    jbyte *ct = (*env)->GetByteArrayElements(env, jct, NULL);
    jbyte *sk = (*env)->GetByteArrayElements(env, jsk, NULL);
    uint8_t *ss = malloc(kem->length_shared_secret);
    jbyteArray result = NULL;

    if (ct && sk && ss &&
        OQS_KEM_decaps(kem, ss, (const uint8_t *) ct,
                       (const uint8_t *) sk) == OQS_SUCCESS) {
        result = to_jbytes(env, ss, kem->length_shared_secret);
    }

    if (ss) OQS_MEM_secure_free(ss, kem->length_shared_secret);
    if (ct) (*env)->ReleaseByteArrayElements(env, jct, ct, JNI_ABORT);
    if (sk) (*env)->ReleaseByteArrayElements(env, jsk, sk, JNI_ABORT);
    OQS_KEM_free(kem);
    return result;
}

// --- ML-DSA-65 (FIPS 204) --------------------------------------------------

// sigKeypair() -> {public_key, secret_key}
JNIEXPORT jobjectArray JNICALL
Java_com_dvma_PqcBridge_mlDsaKeypair(JNIEnv *env, jclass clazz) {
    OQS_SIG *sig = OQS_SIG_new(OQS_SIG_alg_ml_dsa_65);
    if (sig == NULL) return NULL;

    uint8_t *pk = malloc(sig->length_public_key);
    uint8_t *sk = malloc(sig->length_secret_key);
    jobjectArray result = NULL;

    if (pk && sk && OQS_SIG_keypair(sig, pk, sk) == OQS_SUCCESS) {
        jbyteArray jpk = to_jbytes(env, pk, sig->length_public_key);
        jbyteArray jsk = to_jbytes(env, sk, sig->length_secret_key);
        result = pack(env, jpk, jsk);
    }

    if (sk) OQS_MEM_secure_free(sk, sig->length_secret_key);
    free(pk);
    OQS_SIG_free(sig);
    return result;
}

// sign(message, secret_key) -> signature
JNIEXPORT jbyteArray JNICALL
Java_com_dvma_PqcBridge_mlDsaSign(JNIEnv *env, jclass clazz, jbyteArray jmsg,
                                  jbyteArray jsk) {
    OQS_SIG *sig = OQS_SIG_new(OQS_SIG_alg_ml_dsa_65);
    if (sig == NULL) return NULL;

    jbyte *msg = (*env)->GetByteArrayElements(env, jmsg, NULL);
    jsize msg_len = (*env)->GetArrayLength(env, jmsg);
    jbyte *sk = (*env)->GetByteArrayElements(env, jsk, NULL);
    uint8_t *signature = malloc(sig->length_signature);
    size_t sig_len = 0;
    jbyteArray result = NULL;

    if (msg && sk && signature &&
        OQS_SIG_sign(sig, signature, &sig_len, (const uint8_t *) msg,
                     (size_t) msg_len, (const uint8_t *) sk) == OQS_SUCCESS) {
        result = to_jbytes(env, signature, sig_len);
    }

    free(signature);
    if (msg) (*env)->ReleaseByteArrayElements(env, jmsg, msg, JNI_ABORT);
    if (sk) (*env)->ReleaseByteArrayElements(env, jsk, sk, JNI_ABORT);
    OQS_SIG_free(sig);
    return result;
}

// verify(message, signature, public_key) -> boolean
JNIEXPORT jboolean JNICALL
Java_com_dvma_PqcBridge_mlDsaVerify(JNIEnv *env, jclass clazz, jbyteArray jmsg,
                                    jbyteArray jsig, jbyteArray jpk) {
    OQS_SIG *sig = OQS_SIG_new(OQS_SIG_alg_ml_dsa_65);
    if (sig == NULL) return JNI_FALSE;

    jbyte *msg = (*env)->GetByteArrayElements(env, jmsg, NULL);
    jsize msg_len = (*env)->GetArrayLength(env, jmsg);
    jbyte *signature = (*env)->GetByteArrayElements(env, jsig, NULL);
    jsize sig_len = (*env)->GetArrayLength(env, jsig);
    jbyte *pk = (*env)->GetByteArrayElements(env, jpk, NULL);

    OQS_STATUS st = OQS_SIG_verify(sig, (const uint8_t *) msg, (size_t) msg_len,
                                   (const uint8_t *) signature,
                                   (size_t) sig_len, (const uint8_t *) pk);

    if (msg) (*env)->ReleaseByteArrayElements(env, jmsg, msg, JNI_ABORT);
    if (signature) (*env)->ReleaseByteArrayElements(env, jsig, signature, JNI_ABORT);
    if (pk) (*env)->ReleaseByteArrayElements(env, jpk, pk, JNI_ABORT);
    OQS_SIG_free(sig);

    return st == OQS_SUCCESS ? JNI_TRUE : JNI_FALSE;
}
