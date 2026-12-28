import 'dart:io' show Platform;

import 'package:flutter/services.dart';

import 'native_channel.dart';

/// Bridge to DVMA's native `dvma/nscoding` channel (iOS-only; see
/// ios/Runner/DvmaNativeProbes.swift).
///
/// Backs `app_group_nssecurecoding_deserialization` with a native
/// NSKeyedArchiver/NSKeyedUnarchiver round-trip rather than a Dart model:
/// Swift archives an object graph whose top-level object is an attacker-chosen
/// class, then decodes it twice - once with `requiresSecureCoding = false`
/// (the vulnerable path, which instantiates the substituted class) and once
/// with `unarchivedObject(ofClass:from:)` (secure coding on, which throws and
/// refuses the mismatched class). The bug (CWE-502) is genuine Foundation
/// deserialization behavior, inspectable in the Runner binary - it needs NO App
/// Group entitlement because the unsafe decode is local; the "App Group" is
/// only the delivery channel the real attack would use.
///
/// Returns null on non-iOS hosts (Android/desktop/tests) so the caller falls
/// back to its in-app model and the demo still runs everywhere.
class NscodingBridge {
  const NscodingBridge._();

  static const MethodChannel _channel = MethodChannel('dvma/nscoding');

  static bool get isAvailable => Platform.isIOS;

  /// NSSecureCoding deserialization round-trip. [expectedClass] is the
  /// class the reader allows; [attackerClass] is the substituted top-level
  /// class the crafted archive actually encodes. Returns the raw native finding
  /// string, or null off-iOS.
  static Future<String?> secureCodingRoundTrip({
    required String expectedClass,
    required String attackerClass,
  }) =>
      invokeNativeString(_channel, isAvailable, 'secureCodingRoundTrip', {
        'expectedClass': expectedClass,
        'attackerClass': attackerClass,
      });
}
