import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:pointycastle/export.dart';

/// Harvest-now-decrypt-later exposure (classical RSA key-wrap + AES-GCM).
///
/// INTENTIONALLY QUANTUM-VULNERABLE (CWE-326 / CWE-327). The app seals a
/// long-shelf-life secret by encrypting the content with AES-256-GCM (a real,
/// quantum-resistant symmetric cipher) but wrapping the AES content key with
/// classical RSA-2048 key transport and NO post-quantum KEM. The content is
/// safe from a quantum attack; the KEY that unlocks it is not.
///
/// An adversary who captures the sealed blob today can decrypt it once a CRQC
/// recovers the RSA-wrapped content key - the canonical harvest-now-decrypt-
/// later exposure for data with a multi-decade confidentiality requirement
/// (health / financial / identity). Real on-device crypto throughout; the
/// secure path wraps the same content key with real ML-KEM-768 (liboqs).
class HarvestNowCrypto {
  HarvestNowCrypto._(this._public, this._private);

  final RSAPublicKey _public;
  final RSAPrivateKey _private;

  static const String longLivedSecret =
      'patient=Jane Doe; dob=1984-02-11; dx=ICD-10 E11.9; mrn=883120';

  factory HarvestNowCrypto.generate() {
    final params = RSAKeyGeneratorParameters(BigInt.parse('65537'), 2048, 64);
    final rnd = FortunaRandom()..seed(KeyParameter(_seedBytes()));
    final gen = RSAKeyGenerator()..init(ParametersWithRandom(params, rnd));
    final pair = gen.generateKeyPair();
    return HarvestNowCrypto._(
      pair.publicKey as RSAPublicKey,
      pair.privateKey as RSAPrivateKey,
    );
  }

  static Uint8List _seedBytes() {
    final r = Random.secure();
    return Uint8List.fromList(List.generate(32, (_) => r.nextInt(256)));
  }

  /// Seals [longLivedSecret] with real AES-256-GCM, then wraps the content key
  /// with classical RSA-OAEP. Returns the sealed blob an attacker harvests,
  /// plus the (quantum-vulnerable) wrapped key.
  ({
    String algorithm,
    String sealedHex,
    String wrappedKeyHex,
    bool pqcProtected,
    String roundTrip,
    String note,
  })
  classicalSeal() {
    // Real random AES-256 content key + 96-bit GCM nonce.
    final rnd = Random.secure();
    final contentKey = Uint8List.fromList(
      List.generate(32, (_) => rnd.nextInt(256)),
    );
    final nonce = Uint8List.fromList(
      List.generate(12, (_) => rnd.nextInt(256)),
    );

    // Real AES-256-GCM encryption of the long-lived secret.
    final gcm = GCMBlockCipher(AESEngine())
      ..init(
        true,
        AEADParameters(KeyParameter(contentKey), 128, nonce, Uint8List(0)),
      );
    final plaintext = Uint8List.fromList(utf8.encode(longLivedSecret));
    final sealed = gcm.process(plaintext);

    // Classical, quantum-vulnerable KEY TRANSPORT: wrap the AES key with
    // RSA-OAEP. This is the weak link - recoverable by a CRQC.
    final oaep = OAEPEncoding.withSHA256(RSAEngine())
      ..init(true, PublicKeyParameter<RSAPublicKey>(_public));
    final wrappedKey = oaep.process(contentKey);

    // Prove the seal is real by unwrapping + decrypting (as the legit server
    // would today).
    final unwrap = OAEPEncoding.withSHA256(RSAEngine())
      ..init(false, PrivateKeyParameter<RSAPrivateKey>(_private));
    final recoveredKey = unwrap.process(wrappedKey);
    final dec = GCMBlockCipher(AESEngine())
      ..init(
        false,
        AEADParameters(KeyParameter(recoveredKey), 128, nonce, Uint8List(0)),
      );
    final roundTrip = utf8.decode(dec.process(sealed), allowMalformed: true);

    return (
      algorithm:
          'AES-256-GCM + RSA-2048-OAEP key wrap (classical KEM; no ML-KEM)',
      sealedHex: _hex(sealed),
      wrappedKeyHex: _hex(wrappedKey),
      pqcProtected: false,
      roundTrip: roundTrip,
      note:
          'Content is AES-GCM (quantum-safe), but the content KEY is wrapped '
          'with RSA - a CRQC recovers it, decrypting this captured blob. '
          'Harvest-now-decrypt-later.',
    );
  }

  static String _hex(Uint8List b) {
    final head = b.length > 24 ? b.sublist(0, 24) : b;
    final s = head.map((x) => x.toRadixString(16).padLeft(2, '0')).join();
    return b.length > 24 ? '$s… (${b.length} bytes)' : s;
  }
}
