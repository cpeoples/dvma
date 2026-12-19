import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:pointycastle/export.dart';

/// Classical, quantum-forgeable signature (RSA-2048, SHA-256).
///
/// INTENTIONALLY QUANTUM-VULNERABLE (CWE-327). The app authenticates an
/// update/payload with a real RSA-2048 signature generated on-device. RSA
/// signing rests on the integer-factorization assumption, which a
/// cryptographically relevant quantum computer (CRQC) breaks via Shor's
/// algorithm, so once such a machine exists an attacker could forge a
/// signature the app accepts as authentic, defeating code/update integrity
/// (the "trust axis" of the quantum threat).
///
/// Real on-device crypto: a genuine 2048-bit RSA keypair is generated and the
/// sign/verify round-trip below is authentic. The secure comparison path
/// (ML-DSA-65 via the liboqs native binding) is quantum-safe.
class QuantumSignature {
  QuantumSignature._(this._public, this._private);

  final RSAPublicKey _public;
  final RSAPrivateKey _private;

  static const String samplePayload = 'update:dvma-core;version=2.0.1;sha256=…';

  factory QuantumSignature.generate() {
    final params = RSAKeyGeneratorParameters(BigInt.parse('65537'), 2048, 64);
    final rnd = FortunaRandom()..seed(KeyParameter(_seedBytes()));
    final gen = RSAKeyGenerator()..init(ParametersWithRandom(params, rnd));
    final pair = gen.generateKeyPair();
    return QuantumSignature._(
      pair.publicKey as RSAPublicKey,
      pair.privateKey as RSAPrivateKey,
    );
  }

  static Uint8List _seedBytes() {
    final r = Random.secure();
    return Uint8List.fromList(List.generate(32, (_) => r.nextInt(256)));
  }

  /// Real classical RSA-2048/SHA-256 sign + verify over [samplePayload].
  ///
  /// Returns the genuine signature (hex), whether it verifies, and the
  /// quantum-exposure note. The signature is real; only the "a CRQC forges it"
  /// step is described, since no CRQC exists yet.
  ({
    String algorithm,
    String signatureHex,
    bool verified,
    bool pqcProtected,
    String note,
  })
  classicalRsa() {
    final signer = RSASigner(SHA256Digest(), '0609608648016503040201')
      ..init(true, PrivateKeyParameter<RSAPrivateKey>(_private));
    final msg = Uint8List.fromList(utf8.encode(samplePayload));
    final sig = signer.generateSignature(msg);

    final verifier = RSASigner(SHA256Digest(), '0609608648016503040201')
      ..init(false, PublicKeyParameter<RSAPublicKey>(_public));
    final verified = verifier.verifySignature(msg, sig);

    return (
      algorithm: 'RSA-2048 / SHA-256 (classical, quantum-forgeable; no ML-DSA)',
      signatureHex: _hex(sig.bytes),
      verified: verified,
      pqcProtected: false,
      note:
          'Signature rests on integer factorization; a CRQC (Shor) could forge '
          'a valid signature and defeat update integrity. No ML-DSA present.',
    );
  }

  static String _hex(Uint8List b) {
    final head = b.length > 24 ? b.sublist(0, 24) : b;
    final s = head.map((x) => x.toRadixString(16).padLeft(2, '0')).join();
    return b.length > 24 ? '$s… (${b.length} bytes)' : s;
  }
}
