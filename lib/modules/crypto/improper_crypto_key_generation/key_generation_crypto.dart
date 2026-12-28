import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:pointycastle/export.dart';

/// Improper Cryptographic Key Generation (MASWE-0013, CWE-331/CWE-332/CWE-336).
///
/// INTENTIONALLY VULNERABLE, real crypto: a symmetric key is derived from a
/// non-cryptographic PRNG (dart:math Random) seeded with a fixed, guessable
/// value. The entire key is therefore reproducible by anyone who knows (or
/// brute-forces) the seed, so an attacker regenerates the identical key and
/// decrypts real AES-GCM ciphertext without ever seeing the key. The secure
/// path keys from Random.secure() (a CSPRNG), so the key is not reproducible
/// and the attacker's regeneration attempt fails.
///
/// This is independently checkable: the attacker's regenerated key bytes equal
/// the victim's key bytes, and the recovered plaintext equals the original.
class KeyGenerationCrypto {
  KeyGenerationCrypto._();

  /// A small, guessable seed space - the real bug. A fixed seed here, but the
  /// point is the seed is low-entropy and enumerable.
  static const int weakSeed = 1337;

  static Uint8List _aesKeyFromPrng(Random prng) {
    final k = Uint8List(32);
    for (var i = 0; i < k.length; i++) {
      k[i] = prng.nextInt(256);
    }
    return k;
  }

  static ({Uint8List ct, Uint8List nonce, Uint8List tag}) _encrypt(
    Uint8List key,
    String plaintext,
  ) {
    final nonce = Uint8List.fromList(
      List<int>.generate(12, (i) => (weakSeed * (i + 1)) & 0xff),
    );
    final gcm = GCMBlockCipher(AESEngine())
      ..init(true, AEADParameters(KeyParameter(key), 128, nonce, Uint8List(0)));
    final input = Uint8List.fromList(utf8.encode(plaintext));
    final out = gcm.process(input);
    // pointycastle appends the 16-byte tag to the ciphertext.
    final ct = Uint8List.sublistView(out, 0, out.length - 16);
    final tag = Uint8List.sublistView(out, out.length - 16);
    return (ct: ct, nonce: nonce, tag: tag);
  }

  static String _decrypt(
    Uint8List key,
    Uint8List nonce,
    Uint8List ct,
    Uint8List tag,
  ) {
    final gcm = GCMBlockCipher(AESEngine())
      ..init(false, AEADParameters(KeyParameter(key), 128, nonce, Uint8List(0)));
    final combined = Uint8List(ct.length + tag.length)
      ..setAll(0, ct)
      ..setAll(ct.length, tag);
    final out = gcm.process(combined);
    return utf8.decode(out);
  }

  static String _hex(Uint8List b) =>
      b.map((x) => x.toRadixString(16).padLeft(2, '0')).join();

  /// VULN: victim keys from a fixed-seed dart:math Random, encrypts a secret.
  /// Attacker, knowing only the seed, regenerates the identical key and
  /// decrypts. Returns the proof fields.
  static VulnKeyGenResult vulnerableRoundTrip() {
    const secret = 'card=4111111111111111;cvv=123';

    // Victim.
    final victimKey = _aesKeyFromPrng(Random(weakSeed));
    final enc = _encrypt(victimKey, secret);

    // Attacker: only knows/guesses the seed, regenerates the key from scratch.
    final attackerKey = _aesKeyFromPrng(Random(weakSeed));
    final keysEqual = _hex(victimKey) == _hex(attackerKey);
    final recovered = _decrypt(attackerKey, enc.nonce, enc.ct, enc.tag);

    return VulnKeyGenResult(
      victimKeyHex: _hex(victimKey),
      attackerKeyHex: _hex(attackerKey),
      keysEqual: keysEqual,
      ciphertextHex: _hex(enc.ct),
      recoveredPlaintext: recovered,
      originalPlaintext: secret,
    );
  }

  /// SECURE: key from Random.secure() (CSPRNG). An attacker who re-runs keygen
  /// gets a different key, so decryption of the victim ciphertext fails.
  static SecureKeyGenResult secureRoundTrip() {
    const secret = 'card=4111111111111111;cvv=123';

    final victimKey = _aesKeyFromPrng(Random.secure());
    final enc = _encrypt(victimKey, secret);

    // Attacker tries to regenerate the key the same (now CSPRNG) way.
    final attackerKey = _aesKeyFromPrng(Random.secure());
    final keysEqual = _hex(victimKey) == _hex(attackerKey);

    var decryptFailed = false;
    try {
      _decrypt(attackerKey, enc.nonce, enc.ct, enc.tag);
    } catch (_) {
      decryptFailed = true; // GCM tag check rejects the wrong key
    }

    return SecureKeyGenResult(
      keysEqual: keysEqual,
      attackerDecryptFailed: decryptFailed,
      victimKeyHex: _hex(victimKey),
    );
  }
}

class VulnKeyGenResult {
  VulnKeyGenResult({
    required this.victimKeyHex,
    required this.attackerKeyHex,
    required this.keysEqual,
    required this.ciphertextHex,
    required this.recoveredPlaintext,
    required this.originalPlaintext,
  });

  final String victimKeyHex;
  final String attackerKeyHex;
  final bool keysEqual;
  final String ciphertextHex;
  final String recoveredPlaintext;
  final String originalPlaintext;

  bool get fullyBroken =>
      keysEqual && recoveredPlaintext == originalPlaintext;
}

class SecureKeyGenResult {
  SecureKeyGenResult({
    required this.keysEqual,
    required this.attackerDecryptFailed,
    required this.victimKeyHex,
  });

  final bool keysEqual;
  final bool attackerDecryptFailed;
  final String victimKeyHex;
}
