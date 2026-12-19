import 'dart:convert';
import 'dart:io' show Platform;

import 'package:flutter/material.dart';

import '../../../core/evidence_sink.dart';
import '../../../core/native/pqc_bridge.dart';
import '../../../core/theme/dvma_colors.dart';
import '../../../core/vuln_demo_scaffold.dart';
import 'quantum_signature.dart';

/// Quantum-Forgeable Signature (RSA/ECDSA, no ML-DSA).
///
/// Vulnerable: real RSA-2048/SHA-256 signature (quantum-forgeable by Shor).
/// Secure: real ML-DSA-65 sign+verify via the liboqs native binding.
class QuantumVulnerableSignatureScreen extends StatefulWidget {
  const QuantumVulnerableSignatureScreen({super.key});

  static const String vulnId = 'quantum_vulnerable_signature';

  @override
  State<QuantumVulnerableSignatureScreen> createState() =>
      _QuantumVulnerableSignatureScreenState();
}

class _QuantumVulnerableSignatureScreenState
    extends State<QuantumVulnerableSignatureScreen> {
  String? _vulnResult;
  String? _secureResult;
  String? _cryptoKitResult;
  bool _busy = false;

  Future<void> _runVulnerable() async {
    setState(() => _busy = true);
    await Future<void>.delayed(Duration.zero);
    final r = QuantumSignature.generate().classicalRsa();
    setState(() {
      _busy = false;
      _vulnResult =
          'algorithm     : ${r.algorithm}\n'
          'signature     : ${r.signatureHex}\n'
          'verifies      : ${r.verified}\n'
          'pqc protected : ${r.pqcProtected}\n'
          '\$ ${r.note}';
    });
    await DvmaEvidence.record(
      QuantumVulnerableSignatureScreen.vulnId,
      'classical-rsa-sig',
      'RSA-2048/SHA-256 signature=${r.signatureHex}; verifies=${r.verified}; '
          'no ML-DSA. ${r.note}',
    );
  }

  Future<void> _runSecure() async {
    setState(() => _busy = true);
    final res = await PqcBridge.mlDsaSignVerify(
      utf8.encode(QuantumSignature.samplePayload),
    );
    setState(() {
      _busy = false;
      if (res == null) {
        _secureResult =
            'Real ML-DSA-65 runs via the native liboqs binding and is only '
            'available on a device/emulator (not under flutter test).';
      } else if (res['error'] != null) {
        _secureResult = res['error'].toString();
      } else {
        _secureResult =
            'algorithm        : ${res['algorithm']}\n'
            'public key        : ${res['publicKeyLen']} bytes\n'
            'signature         : ${res['signatureLen']} bytes\n'
            'signature (head)  : ${res['signatureHex']}\n'
            'verifies          : ${res['valid']}\n'
            'tampered accepted : ${res['tamperedAccepted']}\n'
            'pqc protected     : ${res['pqcProtected']}';
      }
    });
    if (res != null && res['error'] == null) {
      await DvmaEvidence.record(
        QuantumVulnerableSignatureScreen.vulnId,
        'pqc-mldsa65',
        'Real ${res['algorithm']} sign+verify on-device: '
            'signatureLen=${res['signatureLen']}; '
            'signatureHex=${res['signatureHex']}; '
            'valid=${res['valid']}; '
            'tamperedAccepted=${res['tamperedAccepted']}; '
            'pqcProtected=${res['pqcProtected']} (secure PQC comparison path; '
            'signature binds to content).',
      );
    }
  }

  Future<void> _runCryptoKit() async {
    setState(() => _busy = true);
    final res = await PqcBridge.mlDsaSignVerifyCryptoKit(
      utf8.encode(QuantumSignature.samplePayload),
    );
    setState(() {
      _busy = false;
      if (res == null) {
        _cryptoKitResult =
            'OS-native CryptoKit ML-DSA-65 runs only on a device/simulator.';
      } else if (res['error'] != null) {
        _cryptoKitResult = res['error'].toString();
      } else {
        _cryptoKitResult =
            'algorithm        : ${res['algorithm']}\n'
            'provider          : ${res['provider']}\n'
            'public key        : ${res['publicKeyLen']} bytes\n'
            'signature         : ${res['signatureLen']} bytes\n'
            'signature (head)  : ${res['signatureHex']}\n'
            'verifies          : ${res['valid']}\n'
            'tampered accepted : ${res['tamperedAccepted']}\n'
            'pqc protected     : ${res['pqcProtected']}';
      }
    });
    if (res != null && res['error'] == null) {
      await DvmaEvidence.record(
        QuantumVulnerableSignatureScreen.vulnId,
        'pqc-mldsa65-cryptokit',
        'Real ${res['algorithm']} sign+verify on-device: '
            'signatureLen=${res['signatureLen']}; valid=${res['valid']}; '
            'tamperedAccepted=${res['tamperedAccepted']}; '
            'pqcProtected=${res['pqcProtected']} (OS-native provider; the '
            'platform ships PQC yet 97% of apps use none).',
      );
    }
  }

  @override
  Widget build(BuildContext context) {
    return VulnDemoScaffold(
      vulnId: QuantumVulnerableSignatureScreen.vulnId,
      title: 'Quantum-Forgeable Signature',
      difficulty: DvmaDifficulty.medium,
      explanation:
          'The update/payload is authenticated with a classical RSA-2048 '
          'signature only. RSA signing rests on integer factorization, which '
          'a cryptographically relevant quantum computer breaks via Shor, so '
          'once such a machine exists an attacker could forge a valid '
          'signature and defeat code/update integrity (the trust axis of the '
          'quantum threat). The secure path signs and verifies the same '
          'payload with real ML-DSA-65 (FIPS 204) via the liboqs native '
          'binding, which is quantum-safe.',
      children: [
        if (_busy) const LinearProgressIndicator(),
        DemoActionButton(
          label: 'Vulnerable: classical RSA-2048 signature',
          onPressed: _busy ? () {} : _runVulnerable,
        ),
        if (_vulnResult != null)
          EvidencePanel(label: 'classical RSA signature', value: _vulnResult!),
        DemoActionButton(
          label: 'Secure: real ML-DSA-65 (liboqs)',
          onPressed: _busy ? () {} : _runSecure,
        ),
        if (_secureResult != null)
          EvidencePanel(label: 'ML-DSA-65 result', value: _secureResult!),
        if (Platform.isIOS) ...[
          DemoActionButton(
            label: 'OS-native: ML-DSA-65 (Apple CryptoKit, iOS 26+)',
            onPressed: _busy ? () {} : _runCryptoKit,
          ),
          if (_cryptoKitResult != null)
            EvidencePanel(
              label: 'ML-DSA-65 (CryptoKit) result',
              value: _cryptoKitResult!,
            ),
        ],
      ],
    );
  }
}
