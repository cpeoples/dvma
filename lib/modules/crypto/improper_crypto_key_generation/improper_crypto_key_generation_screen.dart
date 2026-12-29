import 'package:flutter/material.dart';

import '../../../core/evidence_sink.dart';
import '../../../core/native/crypto_key_bridge.dart';
import '../../../core/theme/dvma_colors.dart';
import '../../../core/vuln_demo_scaffold.dart';
import 'key_generation_crypto.dart';

/// Improper Cryptographic Key Generation (MASWE-0013).
///
/// A symmetric key derived from a fixed-seed non-CSPRNG is reproducible, so an
/// attacker regenerates it and decrypts real AES-GCM ciphertext. The secure
/// path keys from a CSPRNG (and, on-device, from the AndroidKeyStore).
class ImproperCryptoKeyGenerationScreen extends StatefulWidget {
  const ImproperCryptoKeyGenerationScreen({super.key});

  static const String vulnId = 'improper_crypto_key_generation';

  @override
  State<ImproperCryptoKeyGenerationScreen> createState() =>
      _ImproperCryptoKeyGenerationScreenState();
}

class _ImproperCryptoKeyGenerationScreenState
    extends State<ImproperCryptoKeyGenerationScreen> {
  String? _vulnResult;
  String? _secureResult;
  String? _nativeResult;

  static String _short(String hex) => hex.length <= 24
      ? hex
      : '${hex.substring(0, 12)}...${hex.substring(hex.length - 12)}';

  Future<void> _runVulnerable() async {
    final r = KeyGenerationCrypto.vulnerableRoundTrip();
    final native = await CryptoKeyBridge.keyGeneration();

    final b = StringBuffer();
    b.writeln('victim key   : ${_short(r.victimKeyHex)}');
    b.writeln('attacker key : ${_short(r.attackerKeyHex)}');
    b.writeln('keys equal (seed known) : ${r.keysEqual}');
    b.writeln('ciphertext   : ${_short(r.ciphertextHex)}');
    b.writeln('recovered    : ${r.recoveredPlaintext}');
    b.writeln('fully broken : ${r.fullyBroken}');

    await DvmaEvidence.record(
      ImproperCryptoKeyGenerationScreen.vulnId,
      'weak-keygen',
      'fixedSeedKeysEqual=${r.keysEqual} :: '
          'attackerRecoveredPlaintext=${r.recoveredPlaintext == r.originalPlaintext} :: '
          'fullyBroken=${r.fullyBroken} :: '
          'nativeKeystore=${native ?? 'unavailable (off-device fallback)'}',
    );

    if (!mounted) return;
    setState(() {
      _vulnResult = b.toString().trimRight();
      _nativeResult = native;
    });
  }

  void _runSecure() {
    final r = KeyGenerationCrypto.secureRoundTrip();
    final b = StringBuffer();
    b.writeln('victim key (CSPRNG) : ${_short(r.victimKeyHex)}');
    b.writeln('attacker regenerated == victim : ${r.keysEqual}');
    b.writeln('attacker decrypt failed (GCM tag) : ${r.attackerDecryptFailed}');
    setState(() => _secureResult = b.toString().trimRight());
  }

  @override
  Widget build(BuildContext context) {
    return VulnDemoScaffold(
      vulnId: ImproperCryptoKeyGenerationScreen.vulnId,
      title: 'Improper Cryptographic Key Generation',
      difficulty: DvmaDifficulty.medium,
      explanation:
          'The AES-256 key is derived from dart:math Random seeded with a '
          'fixed, guessable value, so the whole key is reproducible. The '
          'vulnerable path encrypts a card number with real AES-GCM, then an '
          'attacker who knows only the seed regenerates the identical key and '
          'decrypts the ciphertext - proven by keys-equal and recovered '
          'plaintext. The secure path keys from Random.secure() (a CSPRNG) so '
          'regeneration yields a different key and the GCM tag check rejects it. '
          'On the Pixel, the native panel additionally mints a real '
          'AndroidKeyStore AES-256 key whose material never leaves the keystore '
          '(encoded == null).',
      children: [
        DemoActionButton(
          label: 'Vulnerable: fixed-seed key -> attacker decrypts',
          onPressed: _runVulnerable,
        ),
        if (_vulnResult != null)
          EvidencePanel(
            label: 'weak keygen (real AES-GCM)',
            value: _vulnResult!,
          ),
        if (_nativeResult != null)
          EvidencePanel(
            label: 'real AndroidKeyStore keygen (native)',
            value: _nativeResult!,
          ),
        DemoActionButton(
          label: 'Secure: CSPRNG key, regeneration fails',
          onPressed: _runSecure,
        ),
        if (_secureResult != null)
          EvidencePanel(label: 'CSPRNG keygen', value: _secureResult!),
      ],
    );
  }
}
