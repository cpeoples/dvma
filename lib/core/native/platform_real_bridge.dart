import 'dart:io' show Platform;

import 'package:flutter/services.dart';

import 'native_channel.dart';

/// Bridge to DVMA's native `dvma/platform_real` channel (see
/// PlatformRealProbe.kt).
///
/// These two platform modules must exercise the Android framework, not a
/// Dart model:
///
///  * [parcelBundleTypeMismatch] marshals a real `Bundle` through a real
///    `Parcel` and has a privileged reader request a mismatched type, so the
///    crash/no-crash outcome is the framework's own.
///  * [fidoSchemeResolution] queries the real `PackageManager` for apps that
///    resolve a `fido:` VIEW intent, so the hijack condition is read from the
///    live installed-app set (the companion attacker app can register it).
///
/// On non-Android platforms every method returns null and the screen says so
/// (there is no honest Dart stand-in, so the module simply reports that the
/// real check is Android-only).
class PlatformRealBridge {
  const PlatformRealBridge._();

  static const MethodChannel _channel = MethodChannel('dvma/platform_real');

  static bool get isAvailable => Platform.isAndroid;

  static Future<String?> _invoke(String method) =>
      invokeNativeString(_channel, isAvailable, method);

  /// Parcel/Bundle type-mismatch round-trip outcome, or null off-Android.
  static Future<String?> parcelBundleTypeMismatch() =>
      _invoke('parcelBundleTypeMismatch');

  /// PackageManager `fido:` scheme resolver set + hijack condition, or
  /// null off-Android.
  static Future<String?> fidoSchemeResolution() =>
      _invoke('fidoSchemeResolution');
}
