package com.dvma

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.MethodChannel
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.SecureRandom
import java.security.Signature
import java.util.Random
import javax.crypto.KeyGenerator

/**
 * CryptoKeyProbe - Android key-lifecycle findings for the crypto-key
 * training modules (MASWE-0010/0013/0015/0016).
 *
 * FOR AUTHORIZED SECURITY-TRAINING USE ONLY.
 *
 * Each method performs an operation against the AndroidKeyStore (or, for
 * the vulnerable contrast, a java.util.Random / software key) and reports
 * the concrete, observable property that makes it weak or strong. The modules
 * then render the native finding alongside the deterministic Dart model, so the
 * weakness is proven on the actual platform primitive rather than simulated.
 */
class CryptoKeyProbe(private val keyAlias: String = "dvma_crypto_key_probe") {

    fun register(flutterEngine: FlutterEngine) {
        MethodChannel(flutterEngine.dartExecutor.binaryMessenger, CHANNEL)
            .setMethodCallHandler { call, result ->
                try {
                    when (call.method) {
                        "keyGeneration" -> result.success(keyGeneration())
                        "keyAccessRestriction" -> result.success(keyAccessRestriction())
                        "keyRotation" -> result.success(keyRotation())
                        "signatureGeneration" -> result.success(signatureGeneration())
                        else -> result.notImplemented()
                    }
                } catch (t: Throwable) {
                    result.success("native error: ${t.javaClass.simpleName}: ${t.message}")
                }
            }
    }

    /**
     * MASWE-0013 Improper Cryptographic Key Generation.
     *
     * VULN: an AES key derived from java.util.Random seeded with a fixed value
     * -> fully reproducible key bytes. SECURE: a non-exportable AES key minted
     * inside the AndroidKeyStore hardware-backed provider.
     */
    private fun keyGeneration(): String {
        // VULN: fixed-seed non-CSPRNG keying material.
        val weak = Random(0xC0FFEEL)
        val weakKey = ByteArray(16).also { weak.nextBytes(it) }
        val weakAgain = ByteArray(16).also { Random(0xC0FFEEL).nextBytes(it) }
        val reproducible = weakKey.contentEquals(weakAgain)

        // SECURE: AndroidKeyStore AES key, hardware-backed where available.
        val kg = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        kg.init(
            KeyGenParameterSpec.Builder(
                "${keyAlias}_gen",
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
            )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .build(),
        )
        kg.generateKey()
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        val entry = ks.getEntry("${keyAlias}_gen", null) as KeyStore.SecretKeyEntry
        val insideKeystore = entry.secretKey.encoded == null // non-exportable

        return buildString {
            append("VULN fixed-seed Random(0xC0FFEE) 128-bit key reproducible=")
            append(reproducible)
            append(" firstByte=0x${"%02x".format(weakKey[0])}")
            append(" :: SECURE AndroidKeyStore AES-256 generated;")
            append(" keyMaterialExportable=${!insideKeystore}")
            append(" (encoded==null means the key never leaves the keystore)")
        }
    }

    /**
     * MASWE-0016 Cryptographic Key Access Not Restricted.
     *
     * VULN: a Keystore key with no user-authentication binding is usable by any
     * code in the app the moment the device is unlocked. SECURE: a key bound
     * with setUserAuthenticationRequired(true) requires a recent auth.
     */
    private fun keyAccessRestriction(): String {
        val kg = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        // VULN key: no auth binding.
        kg.init(
            KeyGenParameterSpec.Builder(
                "${keyAlias}_open",
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
            )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .setUserAuthenticationRequired(false)
                .build(),
        )
        kg.generateKey()

        // SECURE key: user-auth bound.
        var secureBound = false
        try {
            kg.init(
                KeyGenParameterSpec.Builder(
                    "${keyAlias}_bound",
                    KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
                )
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                    .setKeySize(256)
                    .setUserAuthenticationRequired(true)
                    .build(),
            )
            kg.generateKey()
            secureBound = true
        } catch (t: Throwable) {
            // A device with no secure lock screen rejects the bound key: that is
            // itself the finding (the restriction cannot be armed).
            secureBound = false
        }

        return buildString {
            append("VULN AndroidKeyStore key '${keyAlias}_open' userAuthRequired=false")
            append(" -> usable by any in-app code once the device is unlocked ::")
            append(" SECURE key '${keyAlias}_bound' userAuthRequired=true armed=")
            append(secureBound)
            append(if (secureBound) " (use gated on recent auth)" else " (no secure lock screen; restriction unavailable)")
        }
    }

    /**
     * MASWE-0015 Cryptographic Key Rotation Not Implemented.
     *
     * VULN: a single static long-lived key alias reused indefinitely. SECURE:
     * versioned aliases (keyAlias_vN) with a current-version pointer so a
     * compromised key is retired and data re-wrapped under a fresh key.
     */
    private fun keyRotation(): String {
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        val kg = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)

        fun mint(alias: String) {
            kg.init(
                KeyGenParameterSpec.Builder(
                    alias,
                    KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
                )
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                    .setKeySize(256)
                    .build(),
            )
            kg.generateKey()
        }

        // VULN: reuse one static alias; creation time never advances.
        if (!ks.containsAlias("${keyAlias}_static")) mint("${keyAlias}_static")
        val staticDate = ks.getCreationDate("${keyAlias}_static")

        // SECURE: rotate to the next version alias and point "current" at it.
        val v1 = "${keyAlias}_v1"
        val v2 = "${keyAlias}_v2"
        if (!ks.containsAlias(v1)) mint(v1)
        mint(v2) // rotation event: a fresh key version
        val rotated = ks.containsAlias(v1) && ks.containsAlias(v2)

        return buildString {
            append("VULN single static alias '${keyAlias}_static' created=")
            append(staticDate)
            append(" reused for all data (no rotation) ::")
            append(" SECURE versioned aliases present v1+v2=$rotated,")
            append(" current->$v2 (old version retained only to decrypt, then retired)")
        }
    }

    /**
     * MASWE-0010 Improper Generation of Cryptographic Signatures (device leg).
     *
     * The cryptographic break (repeated-nonce ECDSA key recovery) runs in
     * Dart with explicit nonce control. Here we report the platform
     * contrast: an AndroidKeyStore EC key performs a SHA256withECDSA
     * sign + verify round-trip (the secure baseline), and we demonstrate the
     * no-verify bug by signing one message and running the platform
     * verifier against a different message, where the verifier returns false,
     * proving that an app that never calls verify() would accept the tampered
     * input. Every boolean below is the return value of an actual verify() call.
     */
    private fun signatureGeneration(): String {
        val signed = "transfer:all->alice".toByteArray()
        val tampered = "transfer:all->attacker".toByteArray()

        val kpg = KeyPairGenerator.getInstance(
            KeyProperties.KEY_ALGORITHM_EC,
            ANDROID_KEYSTORE,
        )
        kpg.initialize(
            KeyGenParameterSpec.Builder(
                "${keyAlias}_sig",
                KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY,
            )
                .setDigests(KeyProperties.DIGEST_SHA256)
                .build(),
        )
        val kp = kpg.generateKeyPair()

        val signer = Signature.getInstance("SHA256withECDSA")
        signer.initSign(kp.private)
        signer.update(signed)
        val sig = signer.sign()

        // Verify against the signed message -> true.
        val verifyGenuine = Signature.getInstance("SHA256withECDSA").run {
            initVerify(kp.public)
            update(signed)
            verify(sig)
        }
        // Verify against a tampered message -> false. An app that skips
        // this call entirely would act on the tampered message as if signed.
        val verifyTampered = Signature.getInstance("SHA256withECDSA").run {
            initVerify(kp.public)
            update(tampered)
            verify(sig)
        }

        return buildString {
            append("SECURE AndroidKeyStore EC SHA256withECDSA: sign(signed) then ")
            append("verify(signed)=$verifyGenuine, verify(tampered)=$verifyTampered")
            append(" sigLen=${sig.size}. A no-verify app accepts the tampered ")
            append("message precisely because verify(tampered)=$verifyTampered ")
            append("is never consulted.")
        }
    }

    private companion object {
        const val CHANNEL = "dvma/crypto_key"
        const val ANDROID_KEYSTORE = "AndroidKeyStore"
    }
}
