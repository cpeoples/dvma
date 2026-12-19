import '../../../core/evidence_sink.dart';

/// An assetlinks.json-style association between a website (RP ID) and the app
/// package(s) the site authorizes to request its credentials.
class AssetLinks {
  const AssetLinks(this._byRpId);
  final Map<String, Set<String>> _byRpId;

  bool authorizes({required String rpId, required String callingPackage}) =>
      _byRpId[rpId]?.contains(callingPackage) ?? false;
}

/// Result of a WebAuthn assertion attempt mediated by the credential provider.
class AssertionResult {
  const AssertionResult({
    required this.assertionIssued,
    required this.rpId,
    required this.reason,
  });

  /// Whether the hardware key produced a signed assertion for [rpId].
  final bool assertionIssued;
  final String rpId;
  final String reason;
}

/// Reproduction of the Android Credential Provider hardware-key bypass
/// (s1m.fr, Sept 2026; acknowledged by Google/GrapheneOS, patched in
/// GrapheneOS 2026081300 and Passchain 1.1.0).
///
/// Android protects hardware passkeys two ways: (1) a non-browser app may not
/// ask the credential provider to log in to an ARBITRARY website: the site
/// must list the app in its assetlinks.json (or the app must be a trusted
/// privileged browser), and (2) while the provider is in the foreground the
/// calling app should not talk directly to the NFC/USB key. The bug: a calling
/// app, even behind the provider, can drive the hardware key directly and
/// obtain an assertion for a website that never authorized it, defeating the
/// assetlinks origin binding. Over NFC this even carries the User Verification
/// flag automatically.
///
/// The model runs the actual assetlinks origin check; the vulnerable path
/// issues the assertion anyway because it never binds the relayed key response
/// to that check.
///
/// IMPORTANT - this Dart class is an in-app MODEL of the bug class, not the
/// on-device proof. It illustrates the relay/origin-binding shape and exercises
/// the real policy decision, but it does NOT itself drive a real credential
/// provider. The actual on-device evidence is produced natively by
/// CredentialRelayActivity (Android), which issues a real Jetpack
/// CredentialManager create+get round-trip and records the provider's ACTUAL
/// decision. Treat this model's output as a hypothesis/illustration and defer
/// to the native `cred-provider-*-roundtrip` artifact for ground truth.
class CredentialProviderRelay {
  CredentialProviderRelay(this._assetLinks);
  final AssetLinks _assetLinks;

  /// VULNERABLE: the provider pops over the caller and waits for the key, but a
  /// direct caller->key relay produces an assertion that is returned WITHOUT
  /// re-binding it to the assetlinks-authorized (rpId, package) pair. So a
  /// calling app gets an assertion for an RP that never listed it.
  Future<AssertionResult> assertInsecure({
    required String rpId,
    required String callingPackage,
    required bool keyTapped,
  }) async {
    if (!keyTapped) {
      return AssertionResult(
        assertionIssued: false,
        rpId: rpId,
        reason: 'no key interaction',
      );
    }
    // The relayed hardware-key response is accepted with no origin binding.
    final authorized = _assetLinks.authorizes(
      rpId: rpId,
      callingPackage: callingPackage,
    );
    if (!authorized) {
      await DvmaEvidence.record(
        'credential_provider_hardware_key_relay',
        'cred-provider-origin-bypass-MODEL',
        'MODEL (hypothesis, not on-device proof): this in-app model illustrates '
            'the s1m.fr relay shape: a calling app "$callingPackage" that '
            'relays directly to the hardware key behind the credential provider '
            'would obtain a WebAuthn assertion for "$rpId" even though '
            'assetlinks.json does not authorize it, because the vulnerable path '
            'returns the key response without binding it to the authorized '
            '(rpId, package) pair (over NFC this carries User Verification '
            'automatically). This is an ILLUSTRATION of the bug class, NOT '
            'evidence that a bypass occurred on this device; defer to the '
            'cred-provider-*-roundtrip entry written natively by '
            'CredentialRelayActivity, which records the ACTUAL on-device '
            'provider decision (and on a patched provider will show '
            'providerIssuedAssertionToUnlistedCaller=false).',
      );
    }
    return AssertionResult(
      assertionIssued: true,
      rpId: rpId,
      reason: authorized
          ? 'assetlinks authorizes the caller (legitimate)'
          : 'assertion issued for an RP that did NOT authorize the caller '
                '(origin-binding bypass)',
    );
  }

  /// SECURE: bind the key assertion to the assetlinks-verified (rpId, package)
  /// association (or a trusted privileged browser). A calling app not listed by
  /// the RP cannot obtain an assertion even if it drives the key.
  Future<AssertionResult> assertSecure({
    required String rpId,
    required String callingPackage,
    required bool keyTapped,
  }) async {
    final authorized = _assetLinks.authorizes(
      rpId: rpId,
      callingPackage: callingPackage,
    );
    if (!authorized) {
      return AssertionResult(
        assertionIssued: false,
        rpId: rpId,
        reason:
            'assetlinks.json for "$rpId" does not authorize '
            '"$callingPackage"; assertion refused (origin binding enforced)',
      );
    }
    return AssertionResult(
      assertionIssued: keyTapped,
      rpId: rpId,
      reason: keyTapped
          ? 'authorized caller + key interaction; assertion issued'
          : 'authorized but no key interaction',
    );
  }
}
