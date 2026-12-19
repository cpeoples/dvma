import '../../../core/evidence_sink.dart';

/// How a tag-dispatch delivery arrived at a registered NFC RW handler. The real
/// attack (TDFA) turns on the ORIGIN of the delivery: a genuine OS dispatch
/// after a physical tap, versus a software-constructed delivery a local app
/// submitted with no NFC interaction.
enum DispatchOrigin {
  /// Delivered by the OS NFC stack after a real tag was physically tapped.
  physicalTap,

  /// Fabricated by a local (zero-permission) app and injected into the
  /// post-discovery dispatch path: the "semantic origin gap".
  softwareForged,
}

/// Result of a payment/RW handler receiving a tag-dispatch delivery.
class DispatchResult {
  const DispatchResult({
    required this.entered,
    required this.reason,
    this.chargeCents = 0,
  });

  /// Whether the handler entered its privileged (e.g. tap-to-pay) flow.
  final bool entered;

  /// Amount a password-free config would have charged (the real side effect).
  final int chargeCents;
  final String reason;
}

/// Reproduction of the NFC Tag-Dispatch Forgery Attack (TDFA), CVE-2026-0081
/// (Li et al., "'Tap' Without Tapping: A Tag Discovery Forgery Attack on
/// Android NFC", USENIX Security '26; 498/597 tested apps confirmed, incl.
/// Alipay / Huawei AI Life / Samsung Galaxy Wearable).
///
/// Tap-to-X apps treat an NFC tap as proof of user proximity and intent. On
/// Android the OS reads the tag then dispatches the data to a registered RW
/// handler; the post-discovery dispatch does not bind the delivery to a real
/// NFC interaction, so a local zero-permission app can construct a
/// tag-dispatch delivery in software and drive an externally-startable RW
/// handler into its privileged flow WITHOUT any tap. On a password-free
/// tap-to-pay configuration this reaches payment completion (subject to the
/// per-transaction cap).
///
/// This is DISTINCT from qr_nfc_to_privileged_action (a real planted/overwritten
/// tag is scanned): here there is NO tag and NO tap at all, the delivery
/// itself is forged and injected into the OS dispatch path.
///
/// The handler runs its actual entry decision over a real delivery object
/// whose origin it fails to verify, and records the forged payment it entered.
class NfcTagDispatchHandler {
  static const int _passwordFreeCapCents = 100000; // ¥1000-style cap analogue

  /// VULNERABLE: enter the tap-to-pay flow on ANY tag-dispatch delivery,
  /// trusting the tap as proof of intent without verifying the delivery
  /// actually originated from a physical NFC interaction. A software-forged
  /// delivery therefore reaches the password-free payment entry.
  Future<DispatchResult> onTagDispatchInsecure({
    required DispatchOrigin origin,
    required int amountCents,
    required bool passwordFree,
  }) async {
    // The flawed assumption: "a dispatch means a user tapped." No origin check.
    final capped = amountCents <= _passwordFreeCapCents;
    final entered = passwordFree && capped;
    if (entered && origin == DispatchOrigin.softwareForged) {
      await DvmaEvidence.record(
        'nfc_tag_dispatch_forgery',
        'tdfa-forged-payment',
        'tap-to-pay handler entered its password-free payment flow from a '
            'SOFTWARE-FORGED tag-dispatch delivery (no physical tap, no NFC '
            'interaction): charged ${amountCents}c under the password-free cap. '
            'Android post-discovery dispatch did not bind the delivery to a '
            'real tap - the semantic origin gap (CVE-2026-0081 / USENIX TDFA).',
      );
    }
    return DispatchResult(
      entered: entered,
      chargeCents: entered ? amountCents : 0,
      reason: entered
          ? (origin == DispatchOrigin.softwareForged
                ? 'entered payment from a forged delivery (no tap)'
                : 'entered payment from a real tap')
          : 'not entered (not password-free or over cap)',
    );
  }

  /// SECURE: bind the privileged flow to a verified physical NFC interaction
  /// (reader-mode session the app itself owns / foreground dispatch it started),
  /// so a software-forged delivery with no real tap is refused regardless of
  /// the password-free configuration.
  Future<DispatchResult> onTagDispatchSecure({
    required DispatchOrigin origin,
    required int amountCents,
    required bool passwordFree,
  }) async {
    if (origin != DispatchOrigin.physicalTap) {
      return const DispatchResult(
        entered: false,
        reason:
            'delivery not bound to a verified physical tap; refused '
            '(no TDFA entry)',
      );
    }
    final capped = amountCents <= _passwordFreeCapCents;
    final entered = passwordFree && capped;
    return DispatchResult(
      entered: entered,
      chargeCents: entered ? amountCents : 0,
      reason: entered
          ? 'entered payment from a verified physical tap'
          : 'real tap but not password-free / over cap',
    );
  }
}
