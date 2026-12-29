import 'package:flutter/material.dart';

import '../../../core/evidence_sink.dart';
import '../../../core/theme/dvma_colors.dart';
import '../../../core/vuln_demo_scaffold.dart';
import 'payload_envelope_crypto.dart';

/// No Application-Level Payload Encryption (MASWE-0062).
///
/// A sensitive payload relies only on TLS, so a TLS-terminating observer reads
/// it verbatim. The secure path wraps it in a real AES-256-GCM envelope.
class AppLevelPayloadEncryptionAbsentScreen extends StatefulWidget {
  const AppLevelPayloadEncryptionAbsentScreen({super.key});

  static const String vulnId = 'app_level_payload_encryption_absent';

  @override
  State<AppLevelPayloadEncryptionAbsentScreen> createState() =>
      _AppLevelPayloadEncryptionAbsentScreenState();
}

class _AppLevelPayloadEncryptionAbsentScreenState
    extends State<AppLevelPayloadEncryptionAbsentScreen> {
  String? _vulnResult;
  String? _secureResult;

  Future<void> _runVulnerable() async {
    final r = PayloadEnvelopeCrypto.vulnerable();
    await DvmaEvidence.record(
      AppLevelPayloadEncryptionAbsentScreen.vulnId,
      'payload-encryption',
      'tlsTerminatingObserverReadsPlaintext=${r.readableByProxy} :: '
          'body=${r.onWireAfterTls}',
    );
    if (!mounted) return;
    setState(() {
      _vulnResult =
          'body after TLS termination:\n${r.onWireAfterTls}\n\n'
          'readable by MITM proxy: ${r.readableByProxy}';
    });
  }

  void _runSecure() {
    final r = PayloadEnvelopeCrypto.secure();
    setState(() {
      _secureResult =
          'ciphertext after TLS termination:\n${r.onWireAfterTls}\n\n'
          'backend recovered: ${r.backendRecovered}\n'
          'recovery correct: ${r.recoveredMatches}\n'
          'tamper rejected (GCM tag): ${r.tamperRejected}';
    });
  }

  @override
  Widget build(BuildContext context) {
    return VulnDemoScaffold(
      vulnId: AppLevelPayloadEncryptionAbsentScreen.vulnId,
      title: 'No Application-Level Payload Encryption',
      difficulty: DvmaDifficulty.medium,
      explanation:
          'The app sends card data relying only on TLS. Anyone who terminates '
          'TLS - a corporate MITM proxy, an interception CA, a compromised CDN '
          'edge, a logging middlebox - reads the body verbatim. The vulnerable '
          'path shows the literal plaintext an on-path observer logs after TLS '
          'termination. The secure path wraps the payload in a real AES-256-GCM '
          'application-layer envelope under a key shared out of band with the '
          'backend, so the same observer sees only ciphertext, the backend '
          'decrypts it, and any tamper is rejected by the GCM tag.',
      children: [
        DemoActionButton(
          label: 'Vulnerable: TLS-only, proxy reads body',
          onPressed: _runVulnerable,
        ),
        if (_vulnResult != null)
          EvidencePanel(label: 'plaintext on the wire', value: _vulnResult!),
        DemoActionButton(
          label: 'Secure: app-layer AES-GCM envelope',
          onPressed: _runSecure,
        ),
        if (_secureResult != null)
          EvidencePanel(label: 'ciphertext envelope', value: _secureResult!),
      ],
    );
  }
}
