import 'package:flutter/material.dart';

import '../../../core/evidence_sink.dart';
import '../../../core/native/pqc_bridge.dart';
import '../../../core/theme/dvma_colors.dart';
import '../../../core/vuln_demo_scaffold.dart';
import 'harvest_now_crypto.dart';

/// Harvest-Now-Decrypt-Later (long-lived secret, classical KEM).
///
/// Vulnerable: real AES-256-GCM content + classical RSA-OAEP key wrap.
/// Secure: wrap the same content key with real ML-KEM-768 (liboqs).
class HarvestNowDecryptLaterScreen extends StatefulWidget {
  const HarvestNowDecryptLaterScreen({super.key});

  static const String vulnId = 'harvest_now_decrypt_later';

  @override
  State<HarvestNowDecryptLaterScreen> createState() =>
      _HarvestNowDecryptLaterScreenState();
}

class _HarvestNowDecryptLaterScreenState
    extends State<HarvestNowDecryptLaterScreen> {
  String? _vulnResult;
  String? _secureResult;
  bool _busy = false;

  Future<void> _runVulnerable() async {
    setState(() => _busy = true);
    await Future<void>.delayed(Duration.zero);
    final r = HarvestNowCrypto.generate().classicalSeal();
    setState(() {
      _busy = false;
      _vulnResult =
          'algorithm       : ${r.algorithm}\n'
          'sealed blob     : ${r.sealedHex}\n'
          'wrapped key     : ${r.wrappedKeyHex}\n'
          'server roundtrip: ${r.roundTrip}\n'
          'pqc protected   : ${r.pqcProtected}\n'
          '\$ ${r.note}';
    });
    await DvmaEvidence.record(
      HarvestNowDecryptLaterScreen.vulnId,
      'harvest-now-blob',
      'Sealed=${r.sealedHex}; RSA-wrapped key=${r.wrappedKeyHex}; captured '
          'blob decryptable once a CRQC breaks the RSA key wrap. ${r.note}',
    );
  }

  Future<void> _runSecure() async {
    setState(() => _busy = true);
    final res = await PqcBridge.mlKemExchange();
    setState(() {
      _busy = false;
      if (res == null) {
        _secureResult =
            'The quantum-safe key wrap uses real ML-KEM-768 via the native '
            'liboqs binding, available only on a device/emulator.';
      } else if (res['error'] != null) {
        _secureResult = res['error'].toString();
      } else {
        _secureResult =
            'content key wrapped with ${res['algorithm']}\n'
            'encapsulated secret: ${res['sharedSecretHex']}\n'
            'ciphertext          : ${res['ciphertextLen']} bytes\n'
            'pqc protected       : ${res['pqcProtected']}\n'
            '\$ captured blob stays confidential beyond Q-Day.';
      }
    });
    if (res != null && res['error'] == null) {
      await DvmaEvidence.record(
        HarvestNowDecryptLaterScreen.vulnId,
        'pqc-mlkem768-keywrap',
        'Real ${res['algorithm']} key wrap on-device: '
            'encapsulatedSecretHex=${res['sharedSecretHex']}; '
            'ciphertextLen=${res['ciphertextLen']}; '
            'agree=${res['agree']}; pqcProtected=${res['pqcProtected']} '
            '(secure PQC comparison path; captured blob stays confidential '
            'beyond Q-Day).',
      );
    }
  }

  @override
  Widget build(BuildContext context) {
    return VulnDemoScaffold(
      vulnId: HarvestNowDecryptLaterScreen.vulnId,
      title: 'Harvest-Now-Decrypt-Later',
      difficulty: DvmaDifficulty.medium,
      explanation:
          'A long-shelf-life secret (health / financial / identity, '
          'confidential for decades) is sealed with real AES-256-GCM, but '
          'the AES content key is wrapped with classical RSA-OAEP and no '
          'post-quantum KEM. The content cipher is quantum-safe; the key that '
          'unlocks it is not. An attacker who captures the blob today decrypts '
          'it once a CRQC recovers the RSA-wrapped key. The secure path wraps '
          'the same content key with real ML-KEM-768 (FIPS 203) via the '
          'liboqs native binding.',
      children: [
        if (_busy) const LinearProgressIndicator(),
        DemoActionButton(
          label: 'Vulnerable: RSA-wrapped content key',
          onPressed: _busy ? () {} : _runVulnerable,
        ),
        if (_vulnResult != null)
          EvidencePanel(label: 'harvested sealed blob', value: _vulnResult!),
        DemoActionButton(
          label: 'Secure: real ML-KEM-768 key wrap (liboqs)',
          onPressed: _busy ? () {} : _runSecure,
        ),
        if (_secureResult != null)
          EvidencePanel(label: 'ML-KEM-768 key wrap', value: _secureResult!),
      ],
    );
  }
}
