import 'dart:io' show Platform;

import 'package:flutter/material.dart';

import '../../../core/evidence_sink.dart';
import '../../../core/native/pqc_bridge.dart';
import '../../../core/theme/dvma_colors.dart';
import '../../../core/vuln_demo_scaffold.dart';
import 'quantum_key_exchange.dart';

/// Quantum-Vulnerable Key Establishment (no ML-KEM / hybrid).
///
/// Vulnerable: real classical P-256 ECDH (quantum-broken by Shor).
/// Secure: real hybrid ML-KEM-768 encapsulation via the liboqs native binding.
class QuantumVulnerableKeyExchangeScreen extends StatefulWidget {
  const QuantumVulnerableKeyExchangeScreen({super.key});

  static const String vulnId = 'quantum_vulnerable_key_exchange';

  @override
  State<QuantumVulnerableKeyExchangeScreen> createState() =>
      _QuantumVulnerableKeyExchangeScreenState();
}

class _QuantumVulnerableKeyExchangeScreenState
    extends State<QuantumVulnerableKeyExchangeScreen> {
  String? _vulnResult;
  String? _secureResult;
  String? _cryptoKitResult;
  bool _busy = false;

  Future<void> _runVulnerable() async {
    setState(() => _busy = true);
    await Future<void>.delayed(Duration.zero);
    final r = QuantumKeyExchange.classicalEcdh();
    setState(() {
      _busy = false;
      _vulnResult =
          'algorithm         : ${r.algorithm}\n'
          'shared secret     : ${r.sharedSecretHex}\n'
          'harvest transcript: ${r.transcriptHex}\n'
          'pqc protected     : ${r.pqcProtected}\n'
          '\$ ${r.note}';
    });
    await DvmaEvidence.record(
      QuantumVulnerableKeyExchangeScreen.vulnId,
      'classical-ecdh',
      'ECDH P-256 shared secret=${r.sharedSecretHex}; harvest transcript '
          '(public keys) recorded; no ML-KEM. ${r.note}',
    );
  }

  Future<void> _runSecure() async {
    setState(() => _busy = true);
    final res = await PqcBridge.mlKemExchange();
    setState(() {
      _busy = false;
      if (res == null) {
        _secureResult =
            'Real ML-KEM-768 runs via the native liboqs binding and is only '
            'available on a device/emulator (not under flutter test).';
      } else if (res['error'] != null) {
        _secureResult = res['error'].toString();
      } else {
        _secureResult =
            'algorithm      : ${res['algorithm']}\n'
            'public key      : ${res['publicKeyLen']} bytes\n'
            'ciphertext      : ${res['ciphertextLen']} bytes\n'
            'shared secret   : ${res['sharedSecretHex']}\n'
            'both sides agree: ${res['agree']}\n'
            'pqc protected   : ${res['pqcProtected']}';
      }
    });
    if (res != null && res['error'] == null) {
      await DvmaEvidence.record(
        QuantumVulnerableKeyExchangeScreen.vulnId,
        'pqc-mlkem768',
        'Real ${res['algorithm']} encapsulation on-device: '
            'sharedSecretHex=${res['sharedSecretHex']}; '
            'agree=${res['agree']}; publicKeyLen=${res['publicKeyLen']}; '
            'ciphertextLen=${res['ciphertextLen']}; '
            'pqcProtected=${res['pqcProtected']} (secure PQC comparison path).',
      );
    }
  }

  Future<void> _runCryptoKit() async {
    setState(() => _busy = true);
    final res = await PqcBridge.mlKemExchangeCryptoKit();
    setState(() {
      _busy = false;
      if (res == null) {
        _cryptoKitResult =
            'OS-native CryptoKit ML-KEM-768 runs only on a device/simulator.';
      } else if (res['error'] != null) {
        _cryptoKitResult = res['error'].toString();
      } else {
        _cryptoKitResult =
            'algorithm      : ${res['algorithm']}\n'
            'provider        : ${res['provider']}\n'
            'public key      : ${res['publicKeyLen']} bytes\n'
            'ciphertext      : ${res['ciphertextLen']} bytes\n'
            'shared secret   : ${res['sharedSecretHex']}\n'
            'both sides agree: ${res['agree']}\n'
            'pqc protected   : ${res['pqcProtected']}';
      }
    });
    if (res != null && res['error'] == null) {
      await DvmaEvidence.record(
        QuantumVulnerableKeyExchangeScreen.vulnId,
        'pqc-mlkem768-cryptokit',
        'Real ${res['algorithm']} on-device: '
            'sharedSecretHex=${res['sharedSecretHex']}; agree=${res['agree']}; '
            'publicKeyLen=${res['publicKeyLen']}; '
            'pqcProtected=${res['pqcProtected']} (OS-native provider; the '
            'platform ships PQC yet 97% of apps use none).',
      );
    }
  }

  @override
  Widget build(BuildContext context) {
    return VulnDemoScaffold(
      vulnId: QuantumVulnerableKeyExchangeScreen.vulnId,
      title: 'Quantum-Vulnerable Key Establishment',
      difficulty: DvmaDifficulty.medium,
      explanation:
          'The app agrees a session key with classical elliptic-curve '
          'Diffie-Hellman (P-256) and no post-quantum KEM. ECDH rests on the '
          'elliptic-curve discrete-log assumption, which a cryptographically '
          'relevant quantum computer breaks via Shor. An attacker who records '
          'this handshake today recovers the session key once a CRQC exists '
          '(harvest-now-decrypt-later). The secure path runs real hybrid '
          'X25519+ML-KEM-768 (FIPS 203) via the liboqs native binding; its '
          'shared secret survives a quantum attack.',
      children: [
        if (_busy) const LinearProgressIndicator(),
        DemoActionButton(
          label: 'Vulnerable: classical ECDH (P-256)',
          onPressed: _busy ? () {} : _runVulnerable,
        ),
        if (_vulnResult != null)
          EvidencePanel(label: 'classical ECDH result', value: _vulnResult!),
        DemoActionButton(
          label: 'Secure: real ML-KEM-768 (liboqs)',
          onPressed: _busy ? () {} : _runSecure,
        ),
        if (_secureResult != null)
          EvidencePanel(label: 'ML-KEM-768 result', value: _secureResult!),
        if (Platform.isIOS) ...[
          DemoActionButton(
            label: 'OS-native: ML-KEM-768 (Apple CryptoKit, iOS 26+)',
            onPressed: _busy ? () {} : _runCryptoKit,
          ),
          if (_cryptoKitResult != null)
            EvidencePanel(
              label: 'ML-KEM-768 (CryptoKit) result',
              value: _cryptoKitResult!,
            ),
        ],
      ],
    );
  }
}
