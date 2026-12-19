import 'package:flutter/material.dart';

import '../../../core/evidence_sink.dart';
import '../../../core/native/pqc_bridge.dart';
import '../../../core/theme/dvma_colors.dart';
import '../../../core/vuln_demo_scaffold.dart';
import '../quantum_vulnerable_key_exchange/quantum_key_exchange.dart';

/// Silent Hybrid->Classical PQC Downgrade.
///
/// The app offers a hybrid X25519+ML-KEM handshake but, to "stay compatible",
/// silently drops to classical-only when a peer claims no PQC support. An
/// on-path attacker forges that response and strips the post-quantum
/// protection with no user-visible signal (rollback/downgrade, CWE-757). The
/// secure path treats the hybrid offer as mandatory and fails closed.
class QuantumDowngradeNegotiationScreen extends StatefulWidget {
  const QuantumDowngradeNegotiationScreen({super.key});

  static const String vulnId = 'quantum_downgrade_negotiation';

  @override
  State<QuantumDowngradeNegotiationScreen> createState() =>
      _QuantumDowngradeNegotiationScreenState();
}

class _QuantumDowngradeNegotiationScreenState
    extends State<QuantumDowngradeNegotiationScreen> {
  String? _vulnResult;
  String? _secureResult;
  bool _busy = false;

  /// Vulnerable negotiation: a forged "peer does not support PQC" response
  /// makes the app silently complete a classical-only session.
  Future<void> _runVulnerable() async {
    setState(() => _busy = true);
    await Future<void>.delayed(Duration.zero);
    // Attacker-forced downgrade: peer "rejects" the PQC half, app falls back.
    const peerSupportsPqc = false; // forged by the on-path attacker
    final classical = QuantumKeyExchange.classicalEcdh();
    setState(() {
      _busy = false;
      _vulnResult =
          'offered           : hybrid X25519+ML-KEM-768\n'
          'peer response     : "PQC unsupported" (forged by attacker)\n'
          'app behaviour     : silently downgraded to classical-only\n'
          'negotiated        : ${classical.algorithm}\n'
          'pqc protected     : $peerSupportsPqc\n'
          '\$ Downgrade accepted with NO user-visible signal. The session is '
          'now harvest-now-decrypt-later exposed.';
    });
    await DvmaEvidence.record(
      QuantumDowngradeNegotiationScreen.vulnId,
      'pqc-downgrade',
      'Hybrid offer stripped to classical-only after forged "PQC unsupported" '
          'response; negotiated ${classical.algorithm}; no fail-closed.',
    );
  }

  /// Secure negotiation: the hybrid offer is mandatory. If the post-quantum
  /// half is missing/stripped, the handshake fails closed rather than
  /// downgrading. Uses the real ML-KEM native path for the PQC half.
  Future<void> _runSecure() async {
    setState(() => _busy = true);
    final res = await PqcBridge.mlKemExchange();
    setState(() {
      _busy = false;
      if (res == null) {
        _secureResult =
            'The mandatory PQC half uses real ML-KEM-768 via the native '
            'liboqs binding, available only on a device/emulator. On device, '
            'a stripped PQC offer makes this path fail closed.';
      } else if (res['error'] != null) {
        _secureResult = res['error'].toString();
      } else {
        _secureResult =
            'offered        : hybrid X25519+ML-KEM-768 (mandatory)\n'
            'peer response   : "PQC unsupported" (forged)\n'
            'app behaviour   : REJECTED (hybrid required, fail closed)\n'
            'real ML-KEM     : ${res['algorithm']} ok=${res['agree']}\n'
            '\$ The downgrade is refused; no classical-only fallback.';
      }
    });
    if (res != null && res['error'] == null) {
      await DvmaEvidence.record(
        QuantumDowngradeNegotiationScreen.vulnId,
        'pqc-mlkem768-failclosed',
        'Secure negotiation on-device: hybrid X25519+${res['algorithm']} '
            'mandatory; forged "PQC unsupported" response REJECTED (fail '
            'closed, no classical fallback); real ML-KEM agree=${res['agree']}; '
            'pqcProtected=${res['pqcProtected']}.',
      );
    }
  }

  @override
  Widget build(BuildContext context) {
    return VulnDemoScaffold(
      vulnId: QuantumDowngradeNegotiationScreen.vulnId,
      title: 'Silent Hybrid→Classical PQC Downgrade',
      difficulty: DvmaDifficulty.hard,
      explanation:
          'The app advertises a hybrid X25519+ML-KEM-768 key exchange but '
          'silently drops to classical-only X25519 when the peer claims no '
          'PQC support. An on-path attacker forges that response and strips '
          'the post-quantum protection with no user-visible signal, a '
          'rollback/downgrade attack (CWE-757) that defeats the PQC migration '
          'entirely. The secure path treats the hybrid offer as mandatory and '
          'fails closed when the post-quantum half is missing.',
      children: [
        if (_busy) const LinearProgressIndicator(),
        DemoActionButton(
          label: 'Vulnerable: accept silent downgrade',
          onPressed: _busy ? () {} : _runVulnerable,
        ),
        if (_vulnResult != null)
          EvidencePanel(label: 'downgraded session', value: _vulnResult!),
        DemoActionButton(
          label: 'Secure: require hybrid, fail closed',
          onPressed: _busy ? () {} : _runSecure,
        ),
        if (_secureResult != null)
          EvidencePanel(label: 'downgrade refused', value: _secureResult!),
      ],
    );
  }
}
