import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';
import 'package:pointycastle/export.dart';

/// Lack of Non-Repudiation for Critical Actions (MASWE-0025, CWE-778/CWE-306).
///
/// INTENTIONALLY VULNERABLE: critical actions (money transfers) are recorded in
/// a plain, mutable log with no integrity protection, so an attacker who
/// reaches the log edits or deletes an entry and the action becomes
/// deniable/untraceable. The secure path keeps a hash-chained, signed audit
/// trail: each entry embeds the hash of the previous entry and is signed with
/// an RSA key, so any edit or deletion breaks the chain and signature
/// verification fails, making tampering detectable (non-repudiation).
///
/// The chain and RSA signatures are produced with the `crypto`/`pointycastle`
/// primitives, so [verifyChain] detects a tampered or dropped entry.
class AuditTrail {
  AuditTrail._(this._public, this._private);

  final RSAPublicKey _public;
  final RSAPrivateKey _private;

  factory AuditTrail.generate() {
    final params = RSAKeyGeneratorParameters(BigInt.parse('65537'), 2048, 64);
    final rnd = FortunaRandom()..seed(KeyParameter(_seed()));
    final gen = RSAKeyGenerator()..init(ParametersWithRandom(params, rnd));
    final pair = gen.generateKeyPair();
    return AuditTrail._(
      pair.publicKey as RSAPublicKey,
      pair.privateKey as RSAPrivateKey,
    );
  }

  static Uint8List _seed() {
    final r = SecureRandom('Fortuna')
      ..seed(
        KeyParameter(
          Uint8List.fromList(
            List<int>.generate(
              32,
              (i) => (DateTime.now().microsecondsSinceEpoch >> i) & 0xff,
            ),
          ),
        ),
      );
    return r.nextBytes(32);
  }

  static String _sha(String s) => sha256.convert(utf8.encode(s)).toString();

  Uint8List _sign(String data) {
    final signer = RSASigner(SHA256Digest(), '0609608648016503040201')
      ..init(true, PrivateKeyParameter<RSAPrivateKey>(_private));
    return signer
        .generateSignature(Uint8List.fromList(utf8.encode(data)))
        .bytes;
  }

  bool _verify(String data, Uint8List sig) {
    final verifier = RSASigner(SHA256Digest(), '0609608648016503040201')
      ..init(false, PublicKeyParameter<RSAPublicKey>(_public));
    try {
      return verifier.verifySignature(
        Uint8List.fromList(utf8.encode(data)),
        RSASignature(sig),
      );
    } on ArgumentError {
      return false;
    }
  }

  // VULNERABLE: plain mutable log

  /// A plain log of actions. No integrity: entries can be edited or removed and
  /// nothing detects it.
  List<String> plainLog(List<String> actions) => List<String>.from(actions);

  /// There is no verification possible on a plain log - tampering is undetectable.
  bool plainLogDetectsTamper(List<String> original, List<String> tampered) {
    // The app has no mechanism to tell these apart; it trusts whatever is there.
    return false;
  }

  // SECURE: hash-chained signed audit trail

  /// Build a hash-chained, signed trail. Each entry = {seq, action, prevHash},
  /// signed; the entry hash feeds the next entry.
  List<AuditEntry> buildChain(List<String> actions) {
    final entries = <AuditEntry>[];
    var prevHash = 'genesis';
    for (var i = 0; i < actions.length; i++) {
      final body = jsonEncode({
        'seq': i,
        'action': actions[i],
        'prev': prevHash,
      });
      final sig = _sign(body);
      final hash = _sha(body);
      entries.add(AuditEntry(body: body, signature: sig, hash: hash));
      prevHash = hash;
    }
    return entries;
  }

  /// Verify every entry's signature AND that the chain links are intact. Any
  /// edited or dropped entry breaks this.
  ChainVerification verifyChain(List<AuditEntry> entries) {
    var prevHash = 'genesis';
    for (var i = 0; i < entries.length; i++) {
      final e = entries[i];
      if (!_verify(e.body, e.signature)) {
        return ChainVerification(
          valid: false,
          brokenAt: i,
          reason: 'signature invalid at seq $i',
        );
      }
      final decoded = jsonDecode(e.body) as Map<String, dynamic>;
      if (decoded['prev'] != prevHash) {
        return ChainVerification(
          valid: false,
          brokenAt: i,
          reason: 'chain link broken at seq $i (prev mismatch)',
        );
      }
      if (_sha(e.body) != e.hash) {
        return ChainVerification(
          valid: false,
          brokenAt: i,
          reason: 'entry hash mismatch at seq $i',
        );
      }
      prevHash = e.hash;
    }
    return const ChainVerification(
      valid: true,
      brokenAt: -1,
      reason: 'all entries signed and chained',
    );
  }
}

class AuditEntry {
  AuditEntry({required this.body, required this.signature, required this.hash});
  final String body;
  final Uint8List signature;
  final String hash;

  /// An attacker edits the action text in place (keeping the old signature).
  AuditEntry tamperedCopy(String newAction) {
    final decoded = jsonDecode(body) as Map<String, dynamic>;
    final newBody = jsonEncode({
      'seq': decoded['seq'],
      'action': newAction,
      'prev': decoded['prev'],
    });
    return AuditEntry(body: newBody, signature: signature, hash: hash);
  }
}

class ChainVerification {
  const ChainVerification({
    required this.valid,
    required this.brokenAt,
    required this.reason,
  });
  final bool valid;
  final int brokenAt;
  final String reason;
}
