package com.dvma

import android.os.Handler
import android.os.Looper
import android.util.Log
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.MethodChannel
import java.util.concurrent.Executors

/**
 * JNI bridge to REAL post-quantum crypto (liboqs) - FOR AUTHORIZED
 * SECURITY-TRAINING USE ONLY.
 *
 * This is the SECURE comparison path for the `quantum` training modules. It
 * runs genuine NIST PQC on-device via liboqs (vendored under
 * src/main/cpp/third_party/liboqs and compiled into libdvma_native.so):
 *
 *  * ML-KEM-768 (FIPS 203) key encapsulation - [mlKemKeypair] / [mlKemEncaps]
 *    / [mlKemDecaps] produce a REAL shared secret.
 *  * ML-DSA-65 (FIPS 204) signatures - [mlDsaKeypair] / [mlDsaSign] /
 *    [mlDsaVerify] produce and check a REAL quantum-safe signature.
 *
 * Nothing here is simulated: the keys, ciphertexts, shared secrets and
 * signatures all come from liboqs' C implementation. The Dart side uses these
 * to show that a post-quantum exchange/signature survives where the classical
 * (ECDH/RSA) vulnerable path does not.
 *
 * Crypto keygen/encaps are CPU-bound; like ProviderIpc, work runs off the
 * platform main thread and the result is posted back, so UIAutomator/Flutter
 * never block (avoids the ANR class we fixed in ProviderIpc.kt).
 */
class PqcBridge {

    // Real native functions implemented in dvma_pqc_bridge.c over liboqs.
    private external fun mlKemKeypair(): Array<ByteArray>?
    private external fun mlKemEncaps(publicKey: ByteArray): Array<ByteArray>?
    private external fun mlKemDecaps(ciphertext: ByteArray, secretKey: ByteArray): ByteArray?
    private external fun mlDsaKeypair(): Array<ByteArray>?
    private external fun mlDsaSign(message: ByteArray, secretKey: ByteArray): ByteArray?
    private external fun mlDsaVerify(
        message: ByteArray,
        signature: ByteArray,
        publicKey: ByteArray,
    ): Boolean

    private val ioExecutor = Executors.newSingleThreadExecutor()
    private val mainHandler = Handler(Looper.getMainLooper())

    /** Run [work] off the main thread; deliver its result (or error) on it. */
    private fun dispatch(result: MethodChannel.Result, work: () -> Any?) {
        ioExecutor.execute {
            val reply = runCatching(work)
            mainHandler.post {
                reply
                    .onSuccess { result.success(it) }
                    .onFailure { result.error("pqc_error", it.message, null) }
            }
        }
    }

    fun register(engine: FlutterEngine) {
        MethodChannel(engine.dartExecutor.binaryMessenger, CHANNEL)
            .setMethodCallHandler { call, result ->
                when (call.method) {
                    // Full real ML-KEM-768 encapsulation round-trip, returning
                    // every artifact Dart needs to prove it (public key size,
                    // ciphertext, and the matching client/server shared secret).
                    "mlKemExchange" -> dispatch(result) { mlKemExchange() }

                    // Full real ML-DSA-65 sign+verify over the caller's message.
                    "mlDsaSignVerify" -> dispatch(result) {
                        val msg = call.argument<ByteArray>("message") ?: ByteArray(0)
                        mlDsaSignVerify(msg)
                    }

                    else -> result.notImplemented()
                }
            }
    }

    /**
     * Real ML-KEM-768 encapsulation: generate a keypair, encapsulate to the
     * public key, decapsulate with the secret key, and confirm both sides
     * derive the SAME shared secret. Returns a map Dart renders as evidence.
     */
    private fun mlKemExchange(): Map<String, Any> {
        val kp = mlKemKeypair() ?: error("ML-KEM keypair failed")
        val (pk, sk) = kp
        val enc = mlKemEncaps(pk) ?: error("ML-KEM encaps failed")
        val (ciphertext, serverSecret) = enc
        val clientSecret = mlKemDecaps(ciphertext, sk) ?: error("ML-KEM decaps failed")
        val agree = serverSecret.contentEquals(clientSecret)
        Log.i(TAG, "ML-KEM-768 exchange: agree=$agree ss=${serverSecret.size}B")
        return mapOf(
            "algorithm" to "ML-KEM-768 (FIPS 203, liboqs)",
            "publicKeyLen" to pk.size,
            "ciphertextLen" to ciphertext.size,
            "sharedSecretHex" to hexHead(serverSecret),
            "agree" to agree,
            "pqcProtected" to true,
        )
    }

    /**
     * Real ML-DSA-65 sign + verify. Also flips a byte of the message and
     * re-verifies to prove the signature genuinely binds to the content.
     */
    private fun mlDsaSignVerify(message: ByteArray): Map<String, Any> {
        val kp = mlDsaKeypair() ?: error("ML-DSA keypair failed")
        val (pk, sk) = kp
        val signature = mlDsaSign(message, sk) ?: error("ML-DSA sign failed")
        val valid = mlDsaVerify(message, signature, pk)
        val tampered = message.copyOf().also { if (it.isNotEmpty()) it[0] = (it[0] + 1).toByte() }
        val tamperedAccepted = mlDsaVerify(tampered, signature, pk)
        Log.i(TAG, "ML-DSA-65 sign/verify: valid=$valid tamperedAccepted=$tamperedAccepted")
        return mapOf(
            "algorithm" to "ML-DSA-65 (FIPS 204, liboqs)",
            "publicKeyLen" to pk.size,
            "signatureLen" to signature.size,
            "signatureHex" to hexHead(signature),
            "valid" to valid,
            "tamperedAccepted" to tamperedAccepted,
            "pqcProtected" to true,
        )
    }

    private fun hexHead(b: ByteArray): String {
        val head = if (b.size > 24) b.copyOf(24) else b
        val s = head.joinToString("") { "%02x".format(it) }
        return if (b.size > 24) "$s… (${b.size} bytes)" else s
    }

    private companion object {
        const val CHANNEL = "dvma/pqc"
        const val TAG = EvidenceStore.TAG

        init {
            System.loadLibrary("dvma_native")
        }
    }
}
