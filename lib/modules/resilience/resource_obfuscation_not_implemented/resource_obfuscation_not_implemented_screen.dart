import 'package:flutter/material.dart';

import '../../../core/evidence_sink.dart';
import '../../../core/theme/dvma_colors.dart';
import '../../../core/vuln_demo_scaffold.dart';
import 'resource_obfuscation.dart';

/// Resource Obfuscation Not Implemented (MASWE-0060).
///
/// A secret ships in cleartext inside app resources, so a `strings` scan
/// recovers it. The secure path ships only an at-rest-encrypted/packed form.
class ResourceObfuscationNotImplementedScreen extends StatefulWidget {
  const ResourceObfuscationNotImplementedScreen({super.key});

  static const String vulnId = 'resource_obfuscation_not_implemented';

  @override
  State<ResourceObfuscationNotImplementedScreen> createState() =>
      _ResourceObfuscationNotImplementedScreenState();
}

class _ResourceObfuscationNotImplementedScreenState
    extends State<ResourceObfuscationNotImplementedScreen> {
  String? _vulnResult;
  String? _secureResult;

  Future<void> _run() async {
    final vulnBlob = ResourceObfuscation.vulnerableResourceBlob();
    final secureBlob = ResourceObfuscation.secureResourceBlob();

    final vulnScan = ResourceObfuscation.scanForSecret(vulnBlob);
    final secureScan = ResourceObfuscation.scanForSecret(secureBlob);
    final runtime = ResourceObfuscation.runtimeRecover(secureBlob);

    await DvmaEvidence.record(
      ResourceObfuscationNotImplementedScreen.vulnId,
      'resource-obfuscation',
      'stringsScanRecoversCleartext=${vulnScan != null} :: '
          'stringsScanOnObfuscated=${secureScan ?? 'null (not recovered)'} :: '
          'runtimeRecoveryStillWorks=${runtime.contains('sk_live_')}',
    );

    if (!mounted) return;
    setState(() {
      _vulnResult =
          'strings scan of cleartext resource:\n'
          'recovered secret: ${vulnScan ?? '(none)'}';
      _secureResult =
          'strings scan of obfuscated resource:\n'
          'recovered secret: ${secureScan ?? '(none - only high-entropy bytes)'}\n\n'
          'app runtime recovery still works: ${runtime.contains('sk_live_')}';
    });
  }

  @override
  Widget build(BuildContext context) {
    return VulnDemoScaffold(
      vulnId: ResourceObfuscationNotImplementedScreen.vulnId,
      title: 'Resource Obfuscation Not Implemented',
      difficulty: DvmaDifficulty.easy,
      explanation:
          'An API secret is shipped in cleartext inside the app resources, so a '
          'trivial strings scan of the package recovers it with no reverse '
          'engineering. Run the demo: a strings-style scan of the vulnerable '
          'resource recovers the live secret, while the same scan of the secure '
          'resource finds only high-entropy bytes because the secret is stored '
          'encrypted at rest under a key derived at runtime - yet the app still '
          'recovers it at runtime. (A production build would AEAD-encrypt and '
          'pack; the point is that no cleartext secret ships in resources.)',
      children: [
        DemoActionButton(label: 'Scan both resources', onPressed: _run),
        if (_vulnResult != null)
          EvidencePanel(
            label: 'cleartext resource (recovered)',
            value: _vulnResult!,
          ),
        if (_secureResult != null)
          EvidencePanel(
            label: 'obfuscated resource (not recovered)',
            value: _secureResult!,
          ),
      ],
    );
  }
}
