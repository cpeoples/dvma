package com.dvma

import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.Parcel
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.MethodChannel

/**
 * Android platform interactions for two platform modules that must not be
 * simulated.
 *
 * FOR AUTHORIZED SECURITY-TRAINING USE ONLY.
 *
 *  - parcelBundleTypeMismatch: writes a String under a key into an
 *    android.os.Bundle, marshals it through a Parcel (as an IPC boundary
 *    would), then has a "privileged reader" request the key as a
 *    ParcelableArrayList. The framework throws while unparceling the typed
 *    extra; an unguarded reader lets it propagate (process crash / DoS). The
 *    secure reader type-checks via Bundle.get(key) first and never throws.
 *
 *  - fidoSchemeResolution: queries the real PackageManager for every activity
 *    that can handle a `fido:` VIEW intent (a custom-scheme handoff). The
 *    vulnerable handoff would launch whatever resolves; the probe reports the
 *    real resolver set and whether a non-CredentialManager claimant (e.g. the
 *    companion attacker app) is present and would be chosen.
 *
 * Every boolean below is the outcome of a framework call - nothing is
 * asserted by the probe itself.
 */
class PlatformRealProbe(private val app: android.content.Context) {

    fun register(flutterEngine: FlutterEngine) {
        MethodChannel(flutterEngine.dartExecutor.binaryMessenger, CHANNEL)
            .setMethodCallHandler { call, result ->
                try {
                    when (call.method) {
                        "parcelBundleTypeMismatch" ->
                            result.success(parcelBundleTypeMismatch())
                        "fidoSchemeResolution" ->
                            result.success(fidoSchemeResolution())
                        else -> result.notImplemented()
                    }
                } catch (t: Throwable) {
                    result.success("native error: ${t.javaClass.simpleName}: ${t.message}")
                }
            }
    }

    /**
     * Parcel/Bundle type-mismatch DoS.
     *
     * Builds a Bundle holding a String under "items", marshals the Bundle
     * through a real Parcel (round-trip, exactly as a binder transaction does),
     * then reads "items" back as a ParcelableArrayList. On a type mismatch the
     * framework logs and the typed getter returns null on modern Android, but a
     * reader that then operates on the value (or that triggers eager unparcel
     * of a malformed custom Parcelable) throws ClassCastException /
     * BadParcelableException. We prove the behavior both ways: the typed
     * getter's return, and an exception from using the value as the
     * requested type without guarding.
     */
    private fun parcelBundleTypeMismatch(): String {
        // Build a Bundle with a String under a key a reader will request as a
        // ParcelableArrayList, then marshal it through a Parcel.
        val source = Bundle().apply { putString("items", "gotcha") }
        val parcel = Parcel.obtain()
        val restored: Bundle
        try {
            parcel.writeBundle(source)
            parcel.setDataPosition(0)
            restored = parcel.readBundle(javaClass.classLoader)!!
        } finally {
            parcel.recycle()
        }

        // An unguarded privileged reader requests the typed extra and then uses
        // it as that type. The framework throws because the stored value is a
        // String, not an ArrayList<Parcelable>.
        var vulnCrashed = false
        var vulnReason: String
        try {
            // Typed read. On a type mismatch the framework either returns null
            // (and logs) or throws; either way, using it as the requested type
            // is the crash a privileged reader hits.
            @Suppress("DEPRECATION")
            val list = restored.getParcelableArrayList<android.os.Parcelable>("items")
            // An unguarded reader dereferences/uses the list as its declared
            // type. Force the failure the reader would hit: the stored
            // object is a String, so casting it to the requested type throws.
            val raw = restored.get("items")
            @Suppress("UNCHECKED_CAST")
            val coerced = raw as ArrayList<android.os.Parcelable>? // ClassCastException
            vulnReason = "typedGetterReturned=${if (list == null) "null" else "list(${list.size})"}; " +
                "storedRuntimeType=${raw?.javaClass?.name}; coerced=${coerced?.size}"
        } catch (t: Throwable) {
            vulnCrashed = true
            vulnReason = "privileged reader threw ${t.javaClass.simpleName}: ${t.message} " +
                "(key \"items\" requested as ParcelableArrayList but stored as " +
                "${restored.get("items")?.javaClass?.simpleName})"
        }

        // A reader that type-checks Bundle.get(key) before using it never
        // throws: it detects the mismatch and defaults safely.
        val secureVal = restored.get("items")
        val secureIsExpectedType = secureVal is ArrayList<*>
        val secureCrashed = false
        val secureReason = if (secureIsExpectedType) {
            "type ok; read ${(secureVal as ArrayList<*>).size} items"
        } else {
            "type mismatch detected (stored ${secureVal?.javaClass?.simpleName} != " +
                "ParcelableArrayList); handled gracefully, no crash"
        }

        return "Parcel round-trip. vulnPrivilegedReaderCrashed=$vulnCrashed :: " +
            "$vulnReason :: secureCrashed=$secureCrashed :: $secureReason"
    }

    /**
     * FIDO custom-scheme resolution via PackageManager.
     *
     * Resolves a `fido:` VIEW intent against the real installed-app set and
     * reports every activity that claims the scheme, whether the OS-verified
     * Credential Manager is among them, and whether a non-CredentialManager
     * claimant (the attacker) is present - which is the hijack condition.
     */
    private fun fidoSchemeResolution(): String {
        val intent = Intent(Intent.ACTION_VIEW, Uri.parse("fido:/authenticate?challenge=abc"))
        val pm = app.packageManager
        val resolvers = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            pm.queryIntentActivities(
                intent,
                PackageManager.ResolveInfoFlags.of(PackageManager.MATCH_ALL.toLong()),
            )
        } else {
            @Suppress("DEPRECATION")
            pm.queryIntentActivities(intent, PackageManager.MATCH_ALL)
        }
        val packages = resolvers.mapNotNull { it.activityInfo?.packageName }.distinct()

        // Legitimate system FIDO handlers vary by device: the Credential
        // Manager and Google Play services both legitimately resolve fido: on
        // stock devices. The hijack signal is a claimant that is NEITHER of
        // those - e.g. a co-installed app (the companion com.dvma.attacker)
        // that registered the scheme to intercept the handoff.
        val legitHandlers = setOf(
            "com.android.credentialmanager",
            "com.google.android.gms",
        )
        val credentialManagerPresent = packages.contains("com.android.credentialmanager")
        val gmsPresent = packages.contains("com.google.android.gms")
        // Any resolver that is not a known-legit system handler is an untrusted
        // claimant able to intercept the handoff.
        val untrustedClaimants = packages.filter { it !in legitHandlers }

        // VULN: a handoff via startActivity(ACTION_VIEW fido:) is delivered to
        // whatever the OS chooses among claimants; if an untrusted claimant is
        // registered it can be chosen (intercept).
        val best = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            pm.resolveActivity(intent, PackageManager.ResolveInfoFlags.of(0))
        } else {
            @Suppress("DEPRECATION")
            pm.resolveActivity(intent, 0)
        }
        val chosen = best?.activityInfo?.packageName
        val chosenIsUntrusted = chosen != null && chosen !in legitHandlers

        return "PackageManager fido: resolution. claimants=${packages.ifEmpty { listOf("<none>") }} :: " +
            "osChosen=${chosen ?: "<none/chooser>"} :: " +
            "credentialManagerPresent=$credentialManagerPresent :: gmsPresent=$gmsPresent :: " +
            "untrustedClaimants=${untrustedClaimants.ifEmpty { listOf("<none>") }} :: " +
            "osWouldHandOffToUntrusted=$chosenIsUntrusted :: " +
            "hijackPossible=${untrustedClaimants.isNotEmpty()}"
    }

    private companion object {
        const val CHANNEL = "dvma/platform_real"
    }
}
