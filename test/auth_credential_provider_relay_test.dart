import 'package:flutter_test/flutter_test.dart';

import 'package:dvma/modules/auth/credential_provider_hardware_key_relay/credential_provider_relay.dart';

/// Regression suite for the credential_provider_hardware_key_relay module. The
/// insecure path must still issue a cross-origin assertion (so an accidental
/// "fix" fails CI) and the secure contrast must enforce the assetlinks binding.
void main() {
  group('credential_provider_hardware_key_relay', () {
    const rpId = 'webauthn.io';
    const attacker = 'com.attacker.credpoc';
    const firstParty = 'io.webauthn.official';
    final assetLinks = const AssetLinks({
      'webauthn.io': {'io.webauthn.official'},
    });

    test(
      'unlisted caller relays key and gets an assertion; secure refuses',
      () async {
        final relay = CredentialProviderRelay(assetLinks);

        // VULN: the attacker app, not listed by webauthn.io, drives the key and
        // the provider returns an assertion anyway (origin-binding bypass).
        final vuln = await relay.assertInsecure(
          rpId: rpId,
          callingPackage: attacker,
          keyTapped: true,
        );
        expect(vuln.assertionIssued, isTrue);
        expect(vuln.rpId, rpId);

        // SECURE: the assetlinks association is enforced -> refused.
        final secure = await relay.assertSecure(
          rpId: rpId,
          callingPackage: attacker,
          keyTapped: true,
        );
        expect(secure.assertionIssued, isFalse);
        expect(secure.reason, contains('does not authorize'));
      },
    );

    test(
      'the authorized first-party app still asserts on the secure path',
      () async {
        final relay = CredentialProviderRelay(assetLinks);
        final secure = await relay.assertSecure(
          rpId: rpId,
          callingPackage: firstParty,
          keyTapped: true,
        );
        expect(secure.assertionIssued, isTrue);
      },
    );
  });
}
