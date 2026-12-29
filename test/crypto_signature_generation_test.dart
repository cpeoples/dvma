import 'package:flutter_test/flutter_test.dart';

import 'package:dvma/modules/crypto/improper_signature_generation/signature_generator.dart';
import 'package:dvma/modules/crypto/improper_crypto_key_generation/key_generation_crypto.dart';
import 'package:dvma/modules/crypto/crypto_key_access_not_restricted/key_access_policy.dart';
import 'package:dvma/modules/crypto/crypto_key_rotation_absent/key_rotation_crypto.dart';

void main() {
  test(
    'repeated-nonce ECDSA genuinely recovers the private key and forges',
    () {
      final g = SignatureGenerator.generate();

      const m1 = 'transfer 10 to alice';
      const m2 = 'transfer 10 to bob';

      // VULN: two signatures reusing the same nonce -> identical r.
      final reused = g.signReusedNonce(m1, m2);
      expect(reused.sig1.r, reused.sig2.r, reason: 'nonce reuse -> same r');

      // ATTACK: recover d from public info + the two signatures.
      final recovered = g.recoverKey(
        sig1: reused.sig1,
        sig2: reused.sig2,
        m1: m1,
        m2: m2,
      );
      expect(
        recovered,
        g.trueKeyForProof,
        reason: 'recovered private key must equal the real one',
      );

      // FORGE: sign an attacker-chosen message with the recovered key.
      const evil = 'transfer 1000000 to attacker';
      final forged = g.forge(evil, recovered);

      // The victim public key's real verifier accepts the forgery.
      expect(
        g.verify(evil, forged),
        isTrue,
        reason: 'forged signature must verify under the victim public key',
      );

      // SECURE: fresh nonce per signature -> different r, no recovery possible.
      final secure = g.signSecure(m1, m2);
      expect(
        secure.sig1.r,
        isNot(secure.sig2.r),
        reason: 'CSPRNG nonce -> distinct r, break impossible',
      );
    },
  );

  test('MASWE-0013 fixed-seed key is reproducible and attacker decrypts', () {
    final r = KeyGenerationCrypto.vulnerableRoundTrip();
    // The attacker, knowing only the seed, regenerates the exact key bytes.
    expect(r.keysEqual, isTrue, reason: 'low-entropy key is reproducible');
    // And decrypts the real AES-GCM ciphertext to the original secret.
    expect(r.recoveredPlaintext, r.originalPlaintext);
    expect(r.fullyBroken, isTrue);
  });

  test('MASWE-0013 CSPRNG key is not reproducible; wrong key fails GCM', () {
    final r = KeyGenerationCrypto.secureRoundTrip();
    expect(r.keysEqual, isFalse, reason: 'CSPRNG -> different key each time');
    expect(
      r.attackerDecryptFailed,
      isTrue,
      reason: 'GCM tag check rejects the regenerated wrong key',
    );
  });

  test(
    'MASWE-0016 unbound key used without auth; secure gate enforces auth',
    () {
      final policy = KeyAccessPolicy();
      final now = DateTime.now().millisecondsSinceEpoch;

      // VULN: used with no authorization at all.
      final vuln = policy.useKeyVulnerable();
      expect(vuln.allowed, isTrue);
      expect(vuln.output, isNotNull);

      // SECURE: no token and expired token are refused; fresh key-bound is ok.
      expect(policy.useKeySecure(null, nowMs: now).allowed, isFalse);
      expect(
        policy
            .useKeySecure(KeyAccessPolicy.expiredAuth(now), nowMs: now)
            .allowed,
        isFalse,
      );
      final fresh = policy.useKeySecure(
        KeyAccessPolicy.freshAuth(now),
        nowMs: now,
      );
      expect(fresh.allowed, isTrue);
      expect(fresh.output, isNotNull);
    },
  );

  test(
    'MASWE-0015 one static key exposes all history; rotation contains it',
    () {
      // VULN: a single leaked key decrypts both epochs.
      final staticR = KeyRotationCrypto.staticScheme();
      expect(staticR.allHistoryExposed, isTrue);
      expect(staticR.recoveredEpoch1, 'epoch1: balance=1000');
      expect(staticR.recoveredEpoch2, 'epoch2: balance=2000');

      // SECURE: a leaked v1 key decrypts only epoch1 and fails GCM on epoch2.
      final rotated = KeyRotationCrypto.rotatedScheme();
      expect(rotated.leakedV1DecryptsEpoch1, isTrue);
      expect(rotated.leakedV1DecryptsEpoch2, isFalse);
      expect(rotated.epoch2Contained, isTrue);
    },
  );
}
