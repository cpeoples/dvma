import 'dart:io' show Platform;

import 'package:flutter/services.dart';

import 'native_channel.dart';

/// Bridge to DVMA's native `dvma/crypto_key` channel (CryptoKeyProbe.kt on
/// Android, DvmaCryptoKeyProbe on iOS).
///
/// The crypto-key modules (MASWE-0010/0013/0015/0016) use this to run an
/// on-device key-lifecycle operation against the platform keystore:
///
/// - [keyGeneration]  : fixed-seed Random key (reproducible) vs an
///   AndroidKeyStore / Secure Enclave key whose material never leaves the
///   keystore (`encoded == null`).
/// - [keyAccessRestriction] : a keystore key with no user-auth binding vs one
///   armed with setUserAuthenticationRequired / kSecAccessControl biometry.
/// - [keyRotation]    : one static long-lived alias vs versioned aliases.
/// - [signatureGeneration] : platform EC sign+verify round-trip.
///
/// Returns null off-device so the caller keeps its deterministic Dart model and
/// the demos still run everywhere; on-device the finding string is the
/// keystore result.
class CryptoKeyBridge {
  const CryptoKeyBridge._();

  static const MethodChannel _channel = MethodChannel('dvma/crypto_key');

  static bool get isAvailable => Platform.isAndroid || Platform.isIOS;

  static Future<String?> _invoke(String method) =>
      invokeNativeString(_channel, isAvailable, method);

  /// Keystore key-generation finding (non-exportable material), or null.
  static Future<String?> keyGeneration() => _invoke('keyGeneration');

  /// User-auth-binding finding on a keystore key, or null.
  static Future<String?> keyAccessRestriction() =>
      _invoke('keyAccessRestriction');

  /// Static-vs-versioned alias finding, or null.
  static Future<String?> keyRotation() => _invoke('keyRotation');

  /// Platform EC sign+verify round-trip finding, or null.
  static Future<String?> signatureGeneration() =>
      _invoke('signatureGeneration');
}
