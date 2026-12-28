import 'dart:convert';
import 'dart:typed_data';

import 'package:pointycastle/export.dart';

/// Improper Generation of Cryptographic Signatures (MASWE-0010, CWE-347/CWE-320).
///
/// INTENTIONALLY VULNERABLE: this is a *real* cryptographic break, not a
/// simulation. ECDSA's security depends on the per-signature nonce `k` being
/// unique and secret. A signer that reuses `k` across two different messages
/// leaks its long-term private key `d`, because from
///
///   s1 = k^-1 (z1 + r*d)  and  s2 = k^-1 (z2 + r*d)   (same k -> same r)
///
/// an attacker solves
///
///   k = (z1 - z2) / (s1 - s2)   (mod n)
///   d = (s1*k - z1) / r         (mod n)
///
/// This helper performs ECDSA by hand over the real NIST P-256 (secp256r1)
/// curve using pointycastle's real field/point arithmetic, so [recoverKey]
/// genuinely reconstructs `d`, and [forge] produces a signature on an
/// attacker-chosen message that pointycastle's real [ECDSASigner] accepts under
/// the victim's public key. The secure path uses a fresh CSPRNG nonce per
/// signature via the library's own signer, so no key leaks.
///
/// The math is independently checkable: `recovered d == original d` and the
/// forged signature verifies true against the real public key.
class SignatureGenerator {
  SignatureGenerator._(this._params, this._d, this._public);

  final ECDomainParameters _params;
  final BigInt _d; // the victim's long-term private key
  final ECPublicKey _public;

  /// Builds a signer with a fresh real P-256 key pair.
  factory SignatureGenerator.generate() {
    final params = ECDomainParameters('prime256v1');
    final rnd = FortunaRandom()..seed(KeyParameter(_seed()));
    final gen = ECKeyGenerator()
      ..init(ParametersWithRandom(ECKeyGeneratorParameters(params), rnd));
    final pair = gen.generateKeyPair();
    final priv = pair.privateKey as ECPrivateKey;
    final pub = pair.publicKey as ECPublicKey;
    return SignatureGenerator._(params, priv.d!, pub);
  }

  BigInt get n => _params.n;
  ECPublicKey get publicKey => _public;

  static Uint8List _seed() {
    final r = SecureRandom('Fortuna');
    final s = KeyParameter(
      Uint8List.fromList(
        List<int>.generate(
          32,
          (i) => (DateTime.now().microsecondsSinceEpoch >> i) & 0xff,
        ),
      ),
    );
    r.seed(s);
    return r.nextBytes(32);
  }

  static BigInt _hashToInt(ECDomainParameters params, String message) {
    final digest = SHA256Digest().process(
      Uint8List.fromList(utf8.encode(message)),
    );
    // Per FIPS 186-4: take the leftmost bits of the hash up to the bit length
    // of the group order n.
    var z = BigInt.parse(
      digest.map((b) => b.toRadixString(16).padLeft(2, '0')).join(),
      radix: 16,
    );
    final excess = (digest.length * 8) - params.n.bitLength;
    if (excess > 0) z = z >> excess;
    return z;
  }

  static BigInt _modInverse(BigInt a, BigInt m) => a.modInverse(m);

  /// Produce a raw ECDSA signature over [message] using an explicit nonce [k].
  /// This is the genuine ECDSA signing equation; forcing [k] is what makes the
  /// vulnerable path exploitable (the library's own signer would never reuse
  /// a nonce).
  ECSignature _signWithNonce(String message, BigInt k) {
    final n = _params.n;
    final z = _hashToInt(_params, message);
    final point = (_params.G * k)!;
    final r = point.x!.toBigInteger()! % n;
    if (r == BigInt.zero) {
      throw StateError('degenerate nonce (r==0); choose another k');
    }
    final s = (_modInverse(k, n) * (z + (r * _d))) % n;
    if (s == BigInt.zero) {
      throw StateError('degenerate nonce (s==0); choose another k');
    }
    return ECSignature(r, s);
  }

  /// VULN: sign two distinct messages reusing the SAME nonce k. Returns the two
  /// real signatures (note r is identical across both - the tell).
  ({ECSignature sig1, ECSignature sig2, String m1, String m2}) signReusedNonce(
    String m1,
    String m2,
  ) {
    // A fixed, "random-looking" nonce the buggy RNG handed out twice.
    final k =
        BigInt.parse(
          '7c3e1b9af40d2655a1c9e0b4d8f6a2731e5c4098bd6f1a3c2e7b5d9048fa1c3e6',
          radix: 16,
        ) %
        _params.n;
    return (
      sig1: _signWithNonce(m1, k),
      sig2: _signWithNonce(m2, k),
      m1: m1,
      m2: m2,
    );
  }

  /// Attacker: recover the private key d from two signatures that reused k.
  /// Returns the recovered d (as BigInt). This is pure public information plus
  /// the two signatures - no access to the private key.
  BigInt recoverKey({
    required ECSignature sig1,
    required ECSignature sig2,
    required String m1,
    required String m2,
  }) {
    final n = _params.n;
    final z1 = _hashToInt(_params, m1);
    final z2 = _hashToInt(_params, m2);
    assert(sig1.r == sig2.r, 'nonce was not reused (r differs)');
    final r = sig1.r;
    // k = (z1 - z2) / (s1 - s2) mod n
    final k = ((z1 - z2) % n * _modInverse((sig1.s - sig2.s) % n, n)) % n;
    // d = (s1*k - z1) / r mod n
    final d = (((sig1.s * k - z1) % n) * _modInverse(r, n)) % n;
    return d % n;
  }

  /// Attacker: forge a signature on [message] using the recovered key [d].
  /// Uses a fresh nonce (the attacker is not forced to reuse anything).
  ECSignature forge(String message, BigInt d) {
    final n = _params.n;
    final z = _hashToInt(_params, message);
    // Any nonce works for the attacker; derive a deterministic non-zero one.
    var k =
        (_hashToInt(_params, 'forge-nonce:$message') % (n - BigInt.one)) +
        BigInt.one;
    final point = (_params.G * k)!;
    final r = point.x!.toBigInteger()! % n;
    final s = (_modInverse(k, n) * (z + (r * d))) % n;
    return ECSignature(r, s);
  }

  /// Real verification against the victim's public key using pointycastle's own
  /// ECDSA verifier (SHA-256). The attacker never had the private key, yet a
  /// forged signature verifies true once d is recovered.
  bool verify(String message, ECSignature sig) {
    final verifier = ECDSASigner(SHA256Digest())
      ..init(false, PublicKeyParameter<ECPublicKey>(_public));
    return verifier.verifySignature(
      Uint8List.fromList(utf8.encode(message)),
      sig,
    );
  }

  /// SECURE contrast: sign with the library's own signer, which draws a fresh
  /// CSPRNG nonce per signature. Signing the same two messages now yields
  /// DIFFERENT r values, so no key recovery is possible.
  ({ECSignature sig1, ECSignature sig2}) signSecure(String m1, String m2) {
    ECSignature one(String m) {
      final rnd = FortunaRandom()..seed(KeyParameter(_seed()));
      final signer = ECDSASigner(SHA256Digest())
        ..init(
          true,
          ParametersWithRandom(
            PrivateKeyParameter<ECPrivateKey>(ECPrivateKey(_d, _params)),
            rnd,
          ),
        );
      return signer.generateSignature(Uint8List.fromList(utf8.encode(m)))
          as ECSignature;
    }

    return (sig1: one(m1), sig2: one(m2));
  }

  /// The true private key, exposed ONLY so a test / the UI can prove the
  /// recovered value equals the original. Never used by the attack path.
  BigInt get trueKeyForProof => _d;
}
