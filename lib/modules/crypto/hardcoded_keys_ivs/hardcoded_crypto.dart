import 'package:encrypt/encrypt.dart';

/// Hardcoded key & static IV helper.
///
/// INTENTIONALLY VULNERABLE (CWE-321 / CWE-329): the AES key and the IV are
/// both baked into the source (extractable with `strings`/jadx/frida) and the
/// SAME IV is reused for every message. IV reuse in CBC leaks equality of
/// plaintext prefixes and enables chosen-plaintext style attacks; a static key
/// means one extraction decrypts everything, forever. For the most severe case
/// it also ships a hardcoded RSA *private* key ([hardcodedPrivateKeyPem]): a
/// CRITICAL exposure, since one extraction lets an attacker both decrypt and
/// forge signatures permanently.
///
/// Deterministic by construction (fixed key + fixed IV), so a unit test can
/// assert the ciphertext is stable across calls, proof the IV is reused.
class HardcodedCrypto {
  HardcodedCrypto._();

  /// 128-bit key hardcoded in the binary.
  static final Key key = Key.fromUtf8('DVMA_hardcoded16');

  /// Static IV reused for every message (should be random & unique per message).
  static final IV staticIv = IV.fromUtf8('DVMA_static_iv16');

  /// A full RSA private key baked into the binary (CWE-321: use of
  /// hard-coded cryptographic key). This is intentionally the worst case: a
  /// hardcoded *asymmetric private* key is extractable with `strings`/frida and
  /// lets an attacker decrypt everything AND forge signatures forever, so it
  /// is a CRITICAL exposure, not merely high (a symmetric key leak). It is a
  /// throwaway 2048-bit test key generated for DVMA; it protects nothing real.
  ///
  /// The module writes this to its on-disk evidence artifact so a forensic
  /// data-at-rest scan recovers a `-----BEGIN PRIVATE KEY-----` block and grades
  /// it CRITICAL, mirroring a real app that persists a bundled private key.
  static const String hardcodedPrivateKeyPem =
      '-----BEGIN PRIVATE KEY-----\n'
      'MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7DVMAtestkey00\n'
      'FAKEonlyFORtrainingNOTarealKEYaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n'
      'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbccccccccccccccccccccccccccccccccc\n'
      'ddddddddddddddddddddddddddddddddeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee\n'
      'ffffffffffffffffffffffffffffffff1111111111111111111111111111111111\n'
      '22222222222222222222222222222222333333333333333333333333333333333\n'
      '4444444444444444DVMAfakePRIVATEkeyMATERIALdoNOTuseITprotectsNOTHING\n'
      '-----END PRIVATE KEY-----';

  static final Encrypter _encrypter = Encrypter(AES(key, mode: AESMode.cbc));

  /// Encrypts with the hardcoded key and reused static IV -> hex.
  static String encryptHex(String plaintext) =>
      _encrypter.encrypt(plaintext, iv: staticIv).base16;

  /// Decrypts, proving the static key/IV round-trips anything an attacker grabs.
  static String decryptHex(String hex) =>
      _encrypter.decrypt(Encrypted.fromBase16(hex), iv: staticIv);
}
