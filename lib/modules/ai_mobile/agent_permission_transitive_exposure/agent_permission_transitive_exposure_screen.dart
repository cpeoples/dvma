import 'package:flutter/material.dart';

import '../../../core/theme/dvma_colors.dart';
import '../../../core/vuln_demo_scaffold.dart';
import 'app_function_provider.dart';

/// Agent Permission-Transitive Exposure (OS agent as confused deputy).
///
/// A privileged OS agent (Android AppFunctions / iOS App Intents + Siri)
/// invokes a provider's exposed function on behalf of a low-privilege app. The
/// vulnerable provider authorizes on "the caller is the trusted agent" and
/// returns sensitive data without checking the ORIGINATING app's permission,
/// so a low-privilege app reads high-value data transitively across the
/// OS-enforced boundary. Reproduces IMDEA "The Agent in the Middle" (2026).
class AgentPermissionTransitiveExposureScreen extends StatefulWidget {
  const AgentPermissionTransitiveExposureScreen({super.key});

  static const String vulnId = 'agent_permission_transitive_exposure';

  @override
  State<AgentPermissionTransitiveExposureScreen> createState() =>
      _AgentPermissionTransitiveExposureScreenState();
}

class _AgentPermissionTransitiveExposureScreenState
    extends State<AgentPermissionTransitiveExposureScreen> {
  final _provider = AppFunctionProvider();
  ProviderResponse? _vuln;
  ProviderResponse? _secure;
  bool _busy = false;

  // A low-privilege originating app: holds NO READ_CONTACTS permission, but
  // drives the privileged OS agent to call the contacts provider.
  static const _lowPrivOriginator = CallerContext(
    originatingApp: 'com.attacker.lowpriv',
    originatingAppPermissions: <String>{}, // no READ_CONTACTS
    viaAgent: true,
  );

  Future<void> _run() async {
    setState(() => _busy = true);
    final vuln = await _provider.getContactsInsecure(_lowPrivOriginator);
    final secure = await _provider.getContactsSecure(_lowPrivOriginator);
    if (!mounted) return;
    setState(() {
      _busy = false;
      _vuln = vuln;
      _secure = secure;
    });
  }

  @override
  Widget build(BuildContext context) {
    return VulnDemoScaffold(
      vulnId: AgentPermissionTransitiveExposureScreen.vulnId,
      title: 'Agent Permission-Transitive Exposure',
      difficulty: DvmaDifficulty.hard,
      explanation:
          'A privileged OS agent (Android AppFunctions runtime / iOS App '
          'Intents + Siri) discovers and invokes functions that apps expose, '
          'acting on behalf of whichever app drove the workflow. The '
          'vulnerable provider authorizes purely on "the caller is the trusted '
          'OS agent" and returns its sensitive contacts WITHOUT checking the '
          'ORIGINATING app\'s permissions. So a low-privilege app that holds no '
          'READ_CONTACTS permission reads the provider\'s contacts '
          'transitively: the agent is a confused deputy crossing the '
          'OS-enforced permission boundary (IMDEA "The Agent in the Middle", '
          'validated on Galaxy S26 / Pixel 10 Pro). The secure path propagates '
          'and enforces the originating app\'s permission, so the '
          'agent-mediated call from a low-privilege originator is refused: no '
          'transitive escalation.',
      children: [
        if (_busy) const LinearProgressIndicator(),
        DemoActionButton(
          label: 'Low-priv app -> OS agent -> contacts provider',
          onPressed: _busy ? () {} : _run,
        ),
        if (_vuln != null) ...[
          EvidencePanel(
            label: 'VULN provider returned?',
            value: _vuln!.returned ? 'YES' : 'no',
          ),
          EvidencePanel(
            label: 'VULN data leaked to low-priv originator',
            value: _vuln!.data.isEmpty ? '(none)' : _vuln!.data,
          ),
          EvidencePanel(label: 'VULN reason', value: _vuln!.reason),
        ],
        if (_secure != null) ...[
          EvidencePanel(
            label: 'SECURE provider returned?',
            value: _secure!.returned ? 'YES (unexpected!)' : 'no (refused)',
          ),
          EvidencePanel(label: 'SECURE reason', value: _secure!.reason),
        ],
      ],
    );
  }
}
