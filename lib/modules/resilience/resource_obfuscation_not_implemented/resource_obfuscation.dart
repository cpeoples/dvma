import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';

/// Resource Obfuscation Not Implemented (MASWE-0060, CWE-312/CWE-316).
///
/// INTENTIONALLY VULNERABLE: a sensitive value (an API secret) is shipped in
/// cleartext inside the app's resources/strings, so a trivial `strings` scan of
/// the package recovers it with no reverse engineering. The secure path never
/// ships the cleartext: it stores only a value encrypted at rest under a key
/// derived at runtime, so the same `strings` scan finds only high-entropy bytes
/// and the secret is recoverable only by running the app's real derivation.
///
/// This is checkable: [scanForSecret] - a literal substring scan standing in
/// for `strings | grep` - recovers the plaintext from the vulnerable blob and
/// fails on the obfuscated blob, while the app's runtime path still recovers it.
class ResourceObfuscation {
  ResourceObfuscation._();

  static const String apiSecret = 'sk_live_DVMA_51H8aQ2mZ9xR3p';

  /// VULN: the resource bundle ships the secret in cleartext.
  static Uint8List vulnerableResourceBlob() =>
      Uint8List.fromList(utf8.encode('api_secret=$apiSecret;region=us'));

  /// A runtime-derived key (in a real app, from Keystore/attestation + a device
  /// binding). Deterministic here only so the demo can round-trip.
  static Uint8List _runtimeKey() =>
      Uint8List.fromList(sha256.convert(utf8.encode('dvma-runtime-binding')).bytes);

  /// SECURE: the resource bundle ships only the secret XORed under the runtime
  /// key (stand-in for encrypt-at-rest + packing), so it is not a cleartext
  /// string. A real build would AEAD-encrypt; the point is no plaintext ships.
  static Uint8List secureResourceBlob() {
    final key = _runtimeKey();
    final clear = utf8.encode('api_secret=$apiSecret;region=us');
    final out = Uint8List(clear.length);
    for (var i = 0; i < clear.length; i++) {
      out[i] = clear[i] ^ key[i % key.length];
    }
    return out;
  }

  /// The app's real runtime recovery of the obfuscated secret.
  static String runtimeRecover(Uint8List blob) {
    final key = _runtimeKey();
    final out = Uint8List(blob.length);
    for (var i = 0; i < blob.length; i++) {
      out[i] = blob[i] ^ key[i % key.length];
    }
    return utf8.decode(out);
  }

  /// A `strings`-style scan: returns the secret if it appears verbatim in the
  /// blob, else null. Stands in for `strings pkg | grep sk_live`.
  static String? scanForSecret(Uint8List blob) {
    final text = String.fromCharCodes(
      blob.where((b) => b >= 0x20 && b < 0x7f),
    );
    final idx = text.indexOf('sk_live_');
    if (idx < 0) return null;
    final end = text.indexOf(';', idx);
    return text.substring(idx, end < 0 ? text.length : end);
  }
}
