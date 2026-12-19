import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:pointycastle/export.dart';

/// Classical, quantum-vulnerable key establishment (P-256 ECDH).
///
/// INTENTIONALLY QUANTUM-VULNERABLE (CWE-327 / CWE-326). The app agrees a
/// session key using classical elliptic-curve Diffie-Hellman over NIST P-256
/// and NO post-quantum KEM. This is real on-device crypto: two genuine P-256
/// keypairs are generated and a real ECDH shared secret is computed, so the
/// handshake transcript below is authentic.
///
/// The vulnerability is the *absence* of post-quantum protection: elliptic-
/// curve Diffie-Hellman rests on the elliptic-curve discrete-log assumption,
/// which a cryptographically relevant quantum computer (CRQC) breaks via
/// Shor's algorithm. An adversary who records this handshake today ("harvest
/// now") recovers the session key once a CRQC exists ("decrypt later"). The
/// secure comparison path (wired to the liboqs native binding) performs a real
/// hybrid X25519+ML-KEM-768 (FIPS 203) exchange whose shared secret survives a
/// quantum attack.
///
/// This is NOT a mock: the keys, the ECDH agreement, and the derived key are
/// all computed for real. Only the "attacker later breaks ECDH" step is, of
/// necessity, described rather than executed (no CRQC exists yet).
class QuantumKeyExchange {
  QuantumKeyExchange._();

  static final ECDomainParameters _p256 = ECDomainParameters('prime256v1');

  /// Result of a real classical ECDH session establishment.
  ///
  /// [algorithm] names the quantum-vulnerable primitive actually run,
  /// [sharedSecretHex] is the genuine derived secret (truncated for display),
  /// [transcriptHex] is the on-the-wire handshake an attacker would "harvest",
  /// and [pqcProtected] records that no post-quantum KEM participated.
  static ({
    String algorithm,
    String sharedSecretHex,
    String transcriptHex,
    bool pqcProtected,
    String note,
  })
  classicalEcdh() {
    final rnd = _seededRandom();

    // Two real P-256 keypairs (client + server), generated on-device.
    final client = _generateKeyPair(rnd);
    final server = _generateKeyPair(rnd);

    // Real ECDH: each side computes the same shared secret from its own
    // private key and the peer's public key.
    final clientAgreement = ECDHBasicAgreement()..init(client.privateKey);
    final serverAgreement = ECDHBasicAgreement()..init(server.privateKey);
    final clientSecret = clientAgreement.calculateAgreement(server.publicKey);
    final serverSecret = serverAgreement.calculateAgreement(client.publicKey);

    // Derive a session key from the agreed secret (HKDF-like: SHA-256 of the
    // big-endian secret). Both sides land on the same value: genuine ECDH.
    final sharedBytes = _bigIntToBytes(clientSecret);
    final sessionKey = SHA256Digest().process(sharedBytes);

    // The handshake transcript an on-path attacker records today: both public
    // keys travel in the clear during ECDH. This is the harvest-now artifact;
    // with a CRQC the private scalar is recoverable from a public point, so
    // the attacker reconstructs this exact session key.
    final transcript = Uint8List.fromList([
      ..._encodePoint(client.publicKey),
      ..._encodePoint(server.publicKey),
    ]);

    assert(clientSecret == serverSecret, 'ECDH must agree');

    return (
      algorithm: 'ECDH P-256 (classical, quantum-vulnerable; no ML-KEM)',
      sharedSecretHex: _hex(sessionKey),
      transcriptHex: _hex(transcript),
      pqcProtected: false,
      note:
          'Recorded now, this transcript yields the session key once a CRQC '
          'breaks P-256 (Shor). No ML-KEM/hybrid protection present.',
    );
  }

  static AsymmetricKeyPair<ECPublicKey, ECPrivateKey> _generateKeyPair(
    SecureRandom rnd,
  ) {
    final gen = ECKeyGenerator()
      ..init(ParametersWithRandom(ECKeyGeneratorParameters(_p256), rnd));
    final pair = gen.generateKeyPair();
    return AsymmetricKeyPair(
      pair.publicKey as ECPublicKey,
      pair.privateKey as ECPrivateKey,
    );
  }

  static SecureRandom _seededRandom() {
    final r = Random.secure();
    final seed = Uint8List.fromList(List.generate(32, (_) => r.nextInt(256)));
    return FortunaRandom()..seed(KeyParameter(seed));
  }

  static Uint8List _encodePoint(ECPublicKey key) {
    final q = key.Q!;
    return q.getEncoded(false); // uncompressed 0x04 || X || Y
  }

  static Uint8List _bigIntToBytes(BigInt v) {
    var hex = v.toRadixString(16);
    if (hex.length.isOdd) hex = '0$hex';
    final out = Uint8List(hex.length ~/ 2);
    for (var i = 0; i < out.length; i++) {
      out[i] = int.parse(hex.substring(i * 2, i * 2 + 2), radix: 16);
    }
    return out;
  }

  static String _hex(Uint8List b) {
    final head = b.length > 24 ? b.sublist(0, 24) : b;
    final s = head.map((x) => x.toRadixString(16).padLeft(2, '0')).join();
    return b.length > 24 ? '$s… (${b.length} bytes)' : s;
  }

  // ignore: unused_element
  static String _b64(Uint8List b) => base64.encode(b);
}
