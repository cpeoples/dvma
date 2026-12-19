package com.dvma

import android.app.Activity
import android.content.Intent
import android.nfc.NdefMessage
import android.nfc.NfcAdapter
import android.os.Bundle
import android.os.Parcelable
import android.util.Log

/**
 * nfc_tag_dispatch_forgery (CVE-2026-0081 / USENIX Security '26 TDFA class).
 *
 * FOR AUTHORIZED SECURITY-TRAINING USE ONLY.
 *
 * A genuinely `exported` reader/writer (RW) handler Activity registered in
 * AndroidManifest.xml for the real NFC tag-dispatch actions
 * (`android.nfc.action.NDEF_DISCOVERED` / `TECH_DISCOVERED`). This is the real
 * Android post-discovery dispatch target: when the OS reads a tag it delivers
 * an `NDEF_DISCOVERED` Intent (with `EXTRA_NDEF_MESSAGES`) to a registered
 * handler. Because that dispatch does NOT bind the delivery to a verified
 * physical NFC interaction, a local app (or `adb`) can construct the SAME
 * Intent in software and deliver it with no tap at all, the "semantic origin
 * gap". The handler treats receipt of the dispatch as proof of a user tap and
 * enters its password-free tap-to-pay flow.
 *
 * Reachable for real from the shell, with NO physical tap:
 *   adb shell am start -n com.dvma/.NfcRwHandlerActivity \
 *     -a android.nfc.action.NDEF_DISCOVERED \
 *     --es order "PAY:4999:merchant-7" --ez password_free true
 */
class NfcRwHandlerActivity : Activity() {

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val action = intent.action ?: "(none)"

        // Parse a real dispatched NDEF payment order if present; otherwise fall
        // back to the extras a software-forged dispatch carries.
        val ndefOrder = parseNdefOrder(intent)
        val order = ndefOrder ?: intent.getStringExtra("order") ?: "PAY:4999:merchant-7"
        val passwordFree = intent.getBooleanExtra("password_free", true)

        // Is this an NFC tag-dispatch action but delivered with NO real tag
        // (no EXTRA_NDEF_MESSAGES / EXTRA_TAG)? That is the software-forged
        // dispatch the TDFA paper constructs.
        val hasRealTag =
            intent.hasExtra(NfcAdapter.EXTRA_TAG) ||
                intent.hasExtra(NfcAdapter.EXTRA_NDEF_MESSAGES)
        val isNfcAction = action == NfcAdapter.ACTION_NDEF_DISCOVERED ||
            action == NfcAdapter.ACTION_TECH_DISCOVERED ||
            action == NfcAdapter.ACTION_TAG_DISCOVERED
        val forged = isNfcAction && !hasRealTag

        val amountCents = order.substringAfter("PAY:", "").substringBefore(":")
            .toIntOrNull() ?: 0
        val capCents = 100000
        // VULN: the handler trusts the dispatch as proof of a tap (it never
        // verifies the delivery came from a physical NFC interaction), so the
        // password-free payment entry runs for a forged dispatch too.
        val entered = passwordFree && amountCents in 1..capCents

        val evidence = buildString {
            append("NFC RW handler received dispatch action=$action; order=$order; ")
            append("realTag=$hasRealTag (EXTRA_NDEF_MESSAGES/EXTRA_TAG present=$hasRealTag); ")
            if (entered && forged) {
                append("ENTERED password-free tap-to-pay for ${amountCents}c from a ")
                append("SOFTWARE-FORGED dispatch with NO physical tap - Android ")
                append("post-discovery dispatch did not bind the delivery to a ")
                append("real tap (CVE-2026-0081 TDFA semantic origin gap).")
            } else if (entered) {
                append("entered tap-to-pay for ${amountCents}c from a real tag dispatch.")
            } else {
                append("did not enter payment (not password-free or over cap).")
            }
        }
        EvidenceStore.record(KEY, evidence)
        Log.w(TAG, evidence)
        finish()
    }

    /** Extract a "PAY:<cents>:<merchant>" order from a real dispatched NDEF
     *  message, if the OS delivered one (EXTRA_NDEF_MESSAGES). */
    private fun parseNdefOrder(intent: Intent): String? {
        val raw = intent.getParcelableArrayExtra(NfcAdapter.EXTRA_NDEF_MESSAGES)
            ?: return null
        val msgs = raw.filterIsInstance<Parcelable>()
            .mapNotNull { it as? NdefMessage }
        for (m in msgs) {
            for (r in m.records) {
                val text = String(r.payload).trim()
                if (text.startsWith("PAY:")) return text
            }
        }
        return null
    }

    companion object {
        const val KEY = "nfc_tag_dispatch_forgery"
        private const val TAG = EvidenceStore.TAG
    }
}
