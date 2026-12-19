import 'dart:io' show Platform;

import 'package:flutter/services.dart';

import 'native_channel.dart';

/// Bridge to DVMA's native `dvma/pqc` channel for post-quantum crypto.
///
/// Invokes NIST PQC from liboqs (see PqcBridge.kt + cpp/dvma_pqc_bridge.c on
/// Android; the iOS Swift shim over the liboqs xcframework): ML-KEM-768
/// (FIPS 203) key encapsulation and ML-DSA-65 (FIPS 204) signatures. This is
/// the secure comparison path for the `quantum` training modules; the shared
/// secrets, ciphertexts and signatures come from the native PQC library rather
/// than being simulated in Dart.
///
/// Returns null on platforms without the native library (desktop, under
/// `flutter test`), so a module can state that the PQC path is device-only.
class PqcBridge {
  const PqcBridge._();

  static const MethodChannel _channel = MethodChannel('dvma/pqc');

  static bool get isAvailable => Platform.isAndroid || Platform.isIOS;

  /// Runs an ML-KEM-768 encapsulation round-trip on-device (keypair ->
  /// encapsulate -> decapsulate), confirming both sides derive the same shared
  /// secret. Returns the native evidence map (algorithm, key/CT sizes,
  /// shared-secret hex, `agree`, `pqcProtected`), or null off-device.
  static Future<Map<String, Object?>?> mlKemExchange() =>
      _invokeMap('mlKemExchange');

  /// Runs an ML-DSA-65 sign+verify over [message] on-device, and re-verifies a
  /// tampered copy to prove the signature binds to the content. Returns the
  /// native evidence map, or null off-device.
  static Future<Map<String, Object?>?> mlDsaSignVerify(List<int> message) =>
      _invokeMap('mlDsaSignVerify', {'message': message});

  /// OS-native PQC comparison (Apple CryptoKit, iOS 26+): real ML-KEM-768 via
  /// `MLKEM768`. Returns the native evidence map (with `provider: cryptokit`),
  /// an `error` map explaining the OS floor on iOS < 26, or null off-device.
  static Future<Map<String, Object?>?> mlKemExchangeCryptoKit() =>
      _invokeMap('mlKemExchangeCryptoKit');

  /// OS-native PQC comparison (Apple CryptoKit, iOS 26+): real ML-DSA-65 via
  /// `MLDSA65` sign+verify+tamper-reject over [message].
  static Future<Map<String, Object?>?> mlDsaSignVerifyCryptoKit(
    List<int> message,
  ) => _invokeMap('mlDsaSignVerifyCryptoKit', {'message': message});

  static Future<Map<String, Object?>?> _invokeMap(
    String method, [
    Map<String, Object?>? args,
  ]) async {
    if (!isAvailable) return null;
    try {
      final res = await _channel.invokeMapMethod<String, Object?>(method, args);
      return res;
    } on MissingPluginException {
      return null;
    } on PlatformException catch (e) {
      return {'error': '$nativeErrorPrefix${e.message}'};
    }
  }
}
