import 'dart:convert';
import 'dart:typed_data';

import 'package:pointycastle/export.dart';

/// Cryptographic Key Rotation Not Implemented (MASWE-0015, CWE-320/CWE-324).
///
/// INTENTIONALLY VULNERABLE, real crypto: the app wraps data under a single
/// static long-lived key that is never rotated. When that one key leaks, every
/// record ever written - past and future - is decryptable. The secure path
/// maintains versioned keys: each record is tagged with the key version that
/// wrapped it, rotation mints a fresh current key, and a compromised OLD key
/// cannot decrypt records written under a NEWER key.
///
/// This is real AES-GCM, so the claims are checkable: with the static scheme a
/// single leaked key decrypts records from every epoch; with the versioned
/// scheme the leaked v1 key decrypts only v1 records and genuinely fails
/// (GCM tag) on v2 records.
class KeyRotationCrypto {
  KeyRotationCrypto._();

  static Uint8List _key(int seedByte) =>
      Uint8List.fromList(List<int>.generate(32, (i) => (seedByte + i) & 0xff));

  static Uint8List _nonce(int epoch) =>
      Uint8List.fromList(List<int>.generate(12, (i) => (epoch * 7 + i) & 0xff));

  static ({Uint8List blob, int version}) _wrap(
    Uint8List key,
    int version,
    String plaintext,
  ) {
    final gcm = GCMBlockCipher(AESEngine())
      ..init(
        true,
        AEADParameters(KeyParameter(key), 128, _nonce(version), Uint8List(0)),
      );
    final out = gcm.process(Uint8List.fromList(utf8.encode(plaintext)));
    return (blob: out, version: version);
  }

  static String? _unwrap(Uint8List key, int version, Uint8List blob) {
    try {
      final gcm = GCMBlockCipher(AESEngine())
        ..init(
          false,
          AEADParameters(KeyParameter(key), 128, _nonce(version), Uint8List(0)),
        );
      return utf8.decode(gcm.process(blob));
    } catch (_) {
      return null; // tag mismatch: wrong key
    }
  }

  /// VULN: one static key wraps records across two epochs. A single leaked key
  /// decrypts BOTH, so there is no containment when it is compromised.
  static StaticKeyResult staticScheme() {
    final staticKey = _key(0x11);
    final r1 = _wrap(staticKey, 1, 'epoch1: balance=1000');
    final r2 = _wrap(staticKey, 2, 'epoch2: balance=2000');

    // Attacker leaks the single static key and decrypts everything.
    final leaked = Uint8List.fromList(staticKey);
    final d1 = _unwrap(leaked, 1, r1.blob);
    final d2 = _unwrap(leaked, 2, r2.blob);

    return StaticKeyResult(
      leakedKeyDecryptsEpoch1: d1 != null,
      leakedKeyDecryptsEpoch2: d2 != null,
      recoveredEpoch1: d1,
      recoveredEpoch2: d2,
    );
  }

  /// SECURE: versioned keys. v1 wraps the first record; rotation mints v2 for
  /// the second. A leaked v1 key decrypts only v1 and fails on v2.
  static RotatedKeyResult rotatedScheme() {
    final v1Key = _key(0x11);
    final v2Key = _key(0x80); // rotation: fresh, unrelated key material
    final r1 = _wrap(v1Key, 1, 'epoch1: balance=1000');
    final r2 = _wrap(v2Key, 2, 'epoch2: balance=2000');

    // Attacker leaks ONLY the old v1 key.
    final leakedV1 = Uint8List.fromList(v1Key);
    final d1 = _unwrap(leakedV1, 1, r1.blob);
    final d2 = _unwrap(leakedV1, 2, r2.blob); // should fail: v2 record

    return RotatedKeyResult(
      leakedV1DecryptsEpoch1: d1 != null,
      leakedV1DecryptsEpoch2: d2 != null,
      recoveredEpoch1: d1,
      epoch2Contained: d2 == null,
    );
  }
}

class StaticKeyResult {
  StaticKeyResult({
    required this.leakedKeyDecryptsEpoch1,
    required this.leakedKeyDecryptsEpoch2,
    required this.recoveredEpoch1,
    required this.recoveredEpoch2,
  });

  final bool leakedKeyDecryptsEpoch1;
  final bool leakedKeyDecryptsEpoch2;
  final String? recoveredEpoch1;
  final String? recoveredEpoch2;

  bool get allHistoryExposed =>
      leakedKeyDecryptsEpoch1 && leakedKeyDecryptsEpoch2;
}

class RotatedKeyResult {
  RotatedKeyResult({
    required this.leakedV1DecryptsEpoch1,
    required this.leakedV1DecryptsEpoch2,
    required this.recoveredEpoch1,
    required this.epoch2Contained,
  });

  final bool leakedV1DecryptsEpoch1;
  final bool leakedV1DecryptsEpoch2;
  final String? recoveredEpoch1;
  final bool epoch2Contained;
}
