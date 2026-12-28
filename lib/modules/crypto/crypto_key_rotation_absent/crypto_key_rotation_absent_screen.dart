import 'package:flutter/material.dart';

import '../../../core/evidence_sink.dart';
import '../../../core/native/crypto_key_bridge.dart';
import '../../../core/theme/dvma_colors.dart';
import '../../../core/vuln_demo_scaffold.dart';
import 'key_rotation_crypto.dart';

/// Cryptographic Key Rotation Not Implemented (MASWE-0015).
///
/// A single static key wraps all records forever, so one leaked key exposes all
/// history. The secure path versions keys so a compromised old key cannot
/// decrypt records written under a newer key.
class CryptoKeyRotationAbsentScreen extends StatefulWidget {
  const CryptoKeyRotationAbsentScreen({super.key});

  static const String vulnId = 'crypto_key_rotation_absent';

  @override
  State<CryptoKeyRotationAbsentScreen> createState() =>
      _CryptoKeyRotationAbsentScreenState();
}

class _CryptoKeyRotationAbsentScreenState
    extends State<CryptoKeyRotationAbsentScreen> {
  String? _vulnResult;
  String? _secureResult;
  String? _nativeResult;

  Future<void> _runVulnerable() async {
    final r = KeyRotationCrypto.staticScheme();
    final native = await CryptoKeyBridge.keyRotation();

    await DvmaEvidence.record(
      CryptoKeyRotationAbsentScreen.vulnId,
      'key-rotation',
      'leakedStaticKeyDecryptsAllHistory=${r.allHistoryExposed} :: '
          'epoch1=${r.recoveredEpoch1} :: epoch2=${r.recoveredEpoch2} :: '
          'native=${native ?? 'unavailable (off-device fallback)'}',
    );

    if (!mounted) return;
    setState(() {
      _vulnResult =
          'leaked key decrypts epoch1 : ${r.leakedKeyDecryptsEpoch1}\n'
          'leaked key decrypts epoch2 : ${r.leakedKeyDecryptsEpoch2}\n'
          'recovered epoch1 : ${r.recoveredEpoch1}\n'
          'recovered epoch2 : ${r.recoveredEpoch2}\n'
          'ALL history exposed by one key : ${r.allHistoryExposed}';
      _nativeResult = native;
    });
  }

  void _runSecure() {
    final r = KeyRotationCrypto.rotatedScheme();
    setState(() {
      _secureResult =
          'leaked v1 key decrypts epoch1 : ${r.leakedV1DecryptsEpoch1}\n'
          'leaked v1 key decrypts epoch2 : ${r.leakedV1DecryptsEpoch2}\n'
          'recovered epoch1 : ${r.recoveredEpoch1}\n'
          'epoch2 contained (v2 key safe) : ${r.epoch2Contained}';
    });
  }

  @override
  Widget build(BuildContext context) {
    return VulnDemoScaffold(
      vulnId: CryptoKeyRotationAbsentScreen.vulnId,
      title: 'Cryptographic Key Rotation Not Implemented',
      difficulty: DvmaDifficulty.medium,
      explanation:
          'The app wraps records under a single static key that is never '
          'rotated, so when that one key leaks, every record ever written is '
          'decryptable. The vulnerable path wraps two epochs of data with real '
          'AES-GCM under one key, then a single leaked key decrypts both. The '
          'secure path versions keys: each record is tagged with the key '
          'version that wrapped it, rotation mints a fresh current key, and a '
          'leaked OLD (v1) key decrypts only v1 records and genuinely fails the '
          'GCM tag check on v2 records - so a compromise is contained to one '
          'epoch. On the Pixel, the native panel maintains real AndroidKeyStore '
          'versioned aliases vs one static alias.',
      children: [
        DemoActionButton(
          label: 'Vulnerable: one static key, leak exposes all',
          onPressed: _runVulnerable,
        ),
        if (_vulnResult != null)
          EvidencePanel(
            label: 'static key (real AES-GCM)',
            value: _vulnResult!,
          ),
        if (_nativeResult != null)
          EvidencePanel(
            label: 'real AndroidKeyStore alias versions (native)',
            value: _nativeResult!,
          ),
        DemoActionButton(
          label: 'Secure: versioned keys, compromise contained',
          onPressed: _runSecure,
        ),
        if (_secureResult != null)
          EvidencePanel(label: 'rotated keys', value: _secureResult!),
      ],
    );
  }
}
