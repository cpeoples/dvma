import 'dart:convert';
import 'dart:typed_data';

import 'package:pointycastle/export.dart';

/// No Application-Level Payload Encryption (MASWE-0062, CWE-319 at the app
/// trust boundary).
///
/// INTENTIONALLY VULNERABLE: the app sends a sensitive payload relying ONLY on
/// transport security (TLS). Anyone who terminates TLS - a corporate MITM
/// proxy, an interception CA, a compromised CDN edge, a logging middlebox -
/// reads the body verbatim. The secure path wraps the payload in a real
/// application-layer AEAD envelope (AES-256-GCM under a key shared out of band
/// with the backend), so a TLS-terminating observer sees only ciphertext.
///
/// Real AES-GCM, so this is checkable: the "on the wire after TLS termination"
/// view is the literal plaintext in the vulnerable case, and indistinguishable
/// ciphertext (tamper-evident) in the secure case.
class PayloadEnvelopeCrypto {
  PayloadEnvelopeCrypto._();

  static final Uint8List _appKey = Uint8List.fromList(
    List<int>.generate(32, (i) => (i * 7 + 3) & 0xff),
  );

  static String _hex(Uint8List b) =>
      b.map((x) => x.toRadixString(16).padLeft(2, '0')).join();

  /// VULN: the body an on-path (post-TLS) observer sees is the plaintext.
  static VulnEnvelopeResult vulnerable() {
    const payload = '{"pan":"4111111111111111","cvv":"123","pin":"4680"}';
    // What a TLS-terminating proxy logs is exactly the body.
    return VulnEnvelopeResult(onWireAfterTls: payload, plaintext: payload);
  }

  /// SECURE: app-layer AES-256-GCM envelope. The observer sees only ciphertext;
  /// the backend (holding the app key) decrypts and tamper is rejected.
  static SecureEnvelopeResult secure() {
    const payload = '{"pan":"4111111111111111","cvv":"123","pin":"4680"}';
    final nonce = Uint8List.fromList(
      List<int>.generate(12, (i) => (i * 11 + 1) & 0xff),
    );
    final enc = GCMBlockCipher(AESEngine())
      ..init(
        true,
        AEADParameters(KeyParameter(_appKey), 128, nonce, Uint8List(0)),
      );
    final ct = enc.process(Uint8List.fromList(utf8.encode(payload)));

    // Backend decrypts with the shared app key.
    final dec = GCMBlockCipher(AESEngine())
      ..init(
        false,
        AEADParameters(KeyParameter(_appKey), 128, nonce, Uint8List(0)),
      );
    final recovered = utf8.decode(dec.process(ct));

    // A TLS-terminating observer who tampers one byte is rejected by the tag.
    var tamperRejected = false;
    final tampered = Uint8List.fromList(ct)..[0] ^= 0xff;
    try {
      final d = GCMBlockCipher(AESEngine())
        ..init(
          false,
          AEADParameters(KeyParameter(_appKey), 128, nonce, Uint8List(0)),
        );
      d.process(tampered);
    } catch (_) {
      tamperRejected = true;
    }

    return SecureEnvelopeResult(
      onWireAfterTls: _hex(ct),
      backendRecovered: recovered,
      recoveredMatches: recovered == payload,
      tamperRejected: tamperRejected,
    );
  }
}

class VulnEnvelopeResult {
  VulnEnvelopeResult({required this.onWireAfterTls, required this.plaintext});
  final String onWireAfterTls;
  final String plaintext;
  bool get readableByProxy => onWireAfterTls == plaintext;
}

class SecureEnvelopeResult {
  SecureEnvelopeResult({
    required this.onWireAfterTls,
    required this.backendRecovered,
    required this.recoveredMatches,
    required this.tamperRejected,
  });
  final String onWireAfterTls;
  final String backendRecovered;
  final bool recoveredMatches;
  final bool tamperRejected;
}
