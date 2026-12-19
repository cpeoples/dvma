import 'package:flutter/material.dart';

import '../../../core/theme/dvma_colors.dart';
import '../../../core/vuln_demo_scaffold.dart';
import 'a11y_exfiltrator.dart';

/// Sensitive Data Leaked via Accessibility Services.
///
/// An accessibility service (granted BIND_ACCESSIBILITY_SERVICE for a
/// legitimate-looking reason) harvests node text from ALL on-screen apps,
/// including password fields and other apps' content, and exfiltrates it.
/// Reproduces MASWE v1.0's new "Sensitive Data Leaked via Accessibility
/// Services" weakness, distinct from accessibility_tree_prompt_injection
/// (a11y text INTO a prompt); here the a11y tree is a data-EXFIL source.
class AccessibilityServiceDataExfiltrationScreen extends StatefulWidget {
  const AccessibilityServiceDataExfiltrationScreen({super.key});

  static const String vulnId = 'accessibility_service_data_exfiltration';

  @override
  State<AccessibilityServiceDataExfiltrationScreen> createState() =>
      _AccessibilityServiceDataExfiltrationScreenState();
}

class _AccessibilityServiceDataExfiltrationScreenState
    extends State<AccessibilityServiceDataExfiltrationScreen> {
  final _exfil = A11yExfiltrator();
  A11yHarvest? _vuln;
  A11yHarvest? _secure;
  bool _busy = false;

  Future<void> _run() async {
    setState(() => _busy = true);
    final vuln = await _exfil.harvestInsecure();
    final secure = await _exfil.harvestSecure();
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
      vulnId: AccessibilityServiceDataExfiltrationScreen.vulnId,
      title: 'Sensitive Data Leaked via Accessibility Services',
      difficulty: DvmaDifficulty.medium,
      explanation:
          'An accessibility service holds BIND_ACCESSIBILITY_SERVICE, granted '
          'for a legitimate-looking reason, which lets it read the '
          'AccessibilityNodeInfo tree of EVERY on-screen app, across window '
          'boundaries. The vulnerable path harvests every node\'s text with no '
          'package scoping and no password redaction, capturing another app\'s '
          'password field and a cross-app OTP in cleartext (the '
          'keylogger-style abuse MASWE v1.0 added as "Sensitive Data Leaked '
          'via Accessibility Services"). This is distinct from a11y-tree '
          'prompt injection: here the tree is a data-exfiltration SOURCE. The '
          'secure path scopes strictly to the service\'s own package and '
          'redacts password / sensitive nodes, so no other app\'s secret ever '
          'leaves.',
      children: [
        if (_busy) const LinearProgressIndicator(),
        DemoActionButton(
          label: 'Harvest accessibility tree',
          onPressed: _busy ? () {} : _run,
        ),
        if (_vuln != null) ...[
          EvidencePanel(
            label: 'VULN collected (all apps, unredacted)',
            value: _vuln!.collected.join('\n'),
          ),
          EvidencePanel(
            label: 'VULN sensitive items captured',
            value: '${_vuln!.sensitiveCount} (incl. password + cross-app OTP)',
          ),
        ],
        if (_secure != null) ...[
          EvidencePanel(
            label: 'SECURE collected (own package, redacted)',
            value: _secure!.collected.isEmpty
                ? '(nothing sensitive collected)'
                : _secure!.collected.join('\n'),
          ),
          EvidencePanel(label: 'SECURE decision', value: _secure!.reason),
        ],
      ],
    );
  }
}
