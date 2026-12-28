import 'package:flutter/material.dart';

import '../../../core/evidence_sink.dart';
import '../../../core/native/resilience_bridge.dart';
import '../../../core/theme/dvma_colors.dart';
import '../../../core/vuln_demo_scaffold.dart';
import 'runtime_integrity_policy.dart';

/// Runtime Code Integrity Not Verified (MASWE-0058).
///
/// The app enables a privileged action while never verifying its own running
/// code is the genuine build. Vulnerable: trusts a client flag. Secure:
/// compares the real runtime signing hash against a pinned known-good value.
class RuntimeCodeIntegrityNotVerifiedScreen extends StatefulWidget {
  const RuntimeCodeIntegrityNotVerifiedScreen({super.key});

  static const String vulnId = 'runtime_code_integrity_not_verified';

  @override
  State<RuntimeCodeIntegrityNotVerifiedScreen> createState() =>
      _RuntimeCodeIntegrityNotVerifiedScreenState();
}

class _RuntimeCodeIntegrityNotVerifiedScreenState
    extends State<RuntimeCodeIntegrityNotVerifiedScreen> {
  String? _vulnResult;
  String? _secureResult;
  String? _liveMeasurement;

  static String? _extractSigningSha(String? native) {
    if (native == null) return null;
    final m = RegExp('liveSigningSha256=([0-9a-fA-F]+)').firstMatch(native);
    return m?.group(1);
  }

  Future<void> _run() async {
    final native = await ResilienceBridge.runtimeCodeIntegrity();
    final liveSha = _extractSigningSha(native);

    // The pin is intentionally a value that will NOT equal the live debug
    // signing hash, so the secure path demonstrates a real refusal of this
    // (differently-signed) build; on a genuine release the pin would be the
    // release signing hash and the secure path would proceed.
    const policy = RuntimeIntegrityPolicy(
      pinnedSigningSha256:
          '0000000000000000000000000000000000000000000000000000000000000000',
    );

    // VULN: a repackaged build just flips the client flag to true.
    final vuln = policy.proceedVulnerable(clientIntegrityFlag: true);
    // SECURE: compare the real runtime hash to the pin.
    final secure = policy.proceedSecure(liveSigningSha256: liveSha);

    await DvmaEvidence.record(
      RuntimeCodeIntegrityNotVerifiedScreen.vulnId,
      'runtime-code-integrity',
      'vulnProceededOnClientFlag=${vuln.proceeded} :: '
          'liveSigningSha256=${liveSha ?? 'unavailable'} :: '
          'secureProceeded=${secure.proceeded} :: secureReason=${secure.reason}',
    );

    if (!mounted) return;
    setState(() {
      _liveMeasurement = native ?? 'native unavailable (off-device fallback)';
      _vulnResult = 'proceeded=${vuln.proceeded}\n${vuln.reason}';
      _secureResult = 'proceeded=${secure.proceeded}\n${secure.reason}';
    });
  }

  @override
  Widget build(BuildContext context) {
    return VulnDemoScaffold(
      vulnId: RuntimeCodeIntegrityNotVerifiedScreen.vulnId,
      title: 'Runtime Code Integrity Not Verified',
      difficulty: DvmaDifficulty.hard,
      explanation:
          'The app performs a privileged action without ever verifying its own '
          'running code is the genuine, unmodified build. The vulnerable path '
          'gates only on a mutable client-side flag, so an attacker who '
          'repackaged and re-signed the app simply sets it true and proceeds. '
          'The secure path consults the runtime signing-certificate hash '
          '(measured natively on the Pixel) and proceeds only if it matches a '
          'pinned known-good value, so a repackaged/re-signed build (different '
          'signing cert) is refused. The live measurement panel shows the '
          'actual runtime values; the pin here is set so the secure path '
          'genuinely refuses this debug-signed build.',
      children: [
        DemoActionButton(label: 'Run integrity decision', onPressed: _run),
        if (_liveMeasurement != null)
          EvidencePanel(
            label: 'real runtime measurement (native)',
            value: _liveMeasurement!,
          ),
        if (_vulnResult != null)
          EvidencePanel(
            label: 'vulnerable: trusts client flag',
            value: _vulnResult!,
          ),
        if (_secureResult != null)
          EvidencePanel(
            label: 'secure: compares real hash to pin',
            value: _secureResult!,
          ),
      ],
    );
  }
}
