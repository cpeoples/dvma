import 'package:flutter_test/flutter_test.dart';

import 'package:dvma/modules/network/overbroad_trust_anchor_pinning/trust_anchor_pinning.dart';
import 'package:dvma/modules/network/certificate_transparency_not_enforced/ct_policy.dart';

/// Regression suite for the trust-anchor / Certificate Transparency training
/// modules (the eMudhra CA lesson). Each test asserts the *insecure* behavior
/// is still present (so an accidental "fix" fails CI) AND that the secure
/// contrast blocks the attack.
void main() {
  group('overbroad_trust_anchor_pinning', () {
    test(
      'broad pinned-root set accepts the cross-signed rogue leaf, '
      'single leaf-SPKI pin rejects it',
      () {
        final policy = TrustAnchorPolicy();
        const rogue = TrustAnchorPolicy.crossSignedRogueLeaf;

        // VULN: the rogue leaf chains to a pinned root (via a cross-signed
        // compromised intermediate), so it is accepted though its SPKI differs.
        final vuln = policy.validate(rogue);
        expect(vuln.accepted, isTrue);
        expect(vuln.mitmPossible, isTrue);
        expect(rogue.leafSpki, isNot(TrustAnchorPolicy.vettedLeafSpki));
        expect(TrustAnchorPolicy.pinnedBroadRootSet, contains(rogue.root));

        // SECURE: pinning the single vetted leaf SPKI refuses the rogue leaf;
        // the cross-signed root is irrelevant.
        final secure = policy.validateSafe(rogue);
        expect(secure.accepted, isFalse);
        expect(secure.mitmPossible, isFalse);

        // SECURE still accepts the genuine vetted leaf.
        final genuine = policy.validateSafe(TrustAnchorPolicy.genuineLeaf);
        expect(genuine.accepted, isTrue);
        expect(genuine.mitmPossible, isFalse);

        // VULN broad pinning accepts the genuine leaf too (same pinned root).
        expect(policy.validate(TrustAnchorPolicy.genuineLeaf).accepted, isTrue);
      },
    );

    test('a chain to a non-pinned root is rejected even by the broad set', () {
      final policy = TrustAnchorPolicy();
      const offRoot = CertChain(
        leafSubject: 'api.corp.example',
        leafSpki: 'sha256/some-other-leaf=',
        chain: ['Random CA', 'Untrusted Root CA'],
      );
      expect(policy.validate(offRoot).accepted, isFalse);
    });
  });

  group('certificate_transparency_not_enforced', () {
    test(
      'CT-disabled build accepts the unlogged rogue leaf, '
      'CT-enforcing build rejects it',
      () {
        final policy = CtPolicy();
        const unlogged = CtPolicy.unloggedRogueLeaf;

        // VULN: CT not enforced -> unlogged leaf (0 SCTs) accepted silently.
        final vuln = policy.validate(unlogged);
        expect(vuln.accepted, isTrue);
        expect(vuln.undetectedMisissuance, isTrue);
        expect(unlogged.validScts, lessThan(CtPolicy.minScts));

        // SECURE: CT enforced -> unlogged leaf refused.
        final secure = policy.validateSafe(unlogged);
        expect(secure.accepted, isFalse);
        expect(secure.undetectedMisissuance, isFalse);

        // SECURE still accepts a genuine, publicly-logged leaf.
        final genuine = policy.validateSafe(CtPolicy.genuineLoggedLeaf);
        expect(genuine.accepted, isTrue);
      },
    );

    test(
      'honest limitation: an attacker-self-logged leaf has valid SCTs and '
      'still passes CT enforcement (CT is detection, not fail-closed)',
      () {
        final policy = CtPolicy();
        const selfLogged = CtPolicy.attackerSelfLoggedLeaf;

        expect(selfLogged.validScts, greaterThanOrEqualTo(CtPolicy.minScts));
        final res = policy.validateSafe(selfLogged);
        expect(res.accepted, isTrue);
        // The point: enforcement passed despite a rogue cert, so detection
        // relies on out-of-band CT-log monitoring.
        expect(res.reason, contains('monitoring'));
      },
    );
  });
}
