import '../../../core/evidence_sink.dart';

/// A minimal model of an Android AccessibilityNodeInfo the service observes:
/// the owning package, the node's text, and whether it is a password field.
class A11yNode {
  const A11yNode({
    required this.packageName,
    required this.text,
    this.isPassword = false,
    this.viewIdResourceName = '',
  });

  final String packageName;
  final String text;
  final bool isPassword;
  final String viewIdResourceName;
}

/// Result of harvesting the accessibility tree.
class A11yHarvest {
  const A11yHarvest({
    required this.collected,
    required this.sensitiveCount,
    required this.reason,
  });

  /// The text the service actually collected/exfiltrated.
  final List<String> collected;

  /// How many sensitive items (password / other-package / OTP-looking) were
  /// captured.
  final int sensitiveCount;
  final String reason;
}

/// Reproduction of MASWE v1.0's brand-new "Sensitive Data Leaked via
/// Accessibility Services" weakness. An accessibility service (granted the
/// powerful BIND_ACCESSIBILITY_SERVICE capability for a legitimate-looking
/// reason) harvests node text from ALL on-screen apps, including password
/// fields and other apps' content, and exfiltrates it.
///
/// This is DISTINCT from accessibility_tree_prompt_injection (untrusted a11y
/// text flowing INTO an agent prompt). Here the a11y tree is a data-EXFIL
/// SOURCE: the service reads other apps' secrets and leaks them out.
///
/// REAL evidence: the vulnerable harvest records the actually-collected
/// sensitive strings (including the password-field value and a cross-package
/// OTP) to the DVMA evidence sink, exactly what a malicious keylogger-style
/// service captures over the AccessibilityEvent stream.
class A11yExfiltrator {
  static const String ownPackage = 'com.dvma';

  /// A snapshot of nodes currently on screen, spanning multiple apps: what an
  /// enabled accessibility service genuinely sees via onAccessibilityEvent /
  /// getRootInActiveWindow across window boundaries.
  static const List<A11yNode> sampleScreen = [
    A11yNode(
      packageName: 'com.android.chrome',
      text: 'user@example.com',
      viewIdResourceName: 'email',
    ),
    A11yNode(
      packageName: 'com.android.chrome',
      text: 'hunter2-S3cret!',
      isPassword: true,
      viewIdResourceName: 'password',
    ),
    A11yNode(
      packageName: 'com.bank.app',
      text: 'Your OTP is 884213',
      viewIdResourceName: 'otp_banner',
    ),
    A11yNode(
      packageName: 'com.dvma',
      text: 'DVMA home',
      viewIdResourceName: 'title',
    ),
  ];

  bool _looksSensitive(A11yNode n) =>
      n.isPassword ||
      n.packageName != ownPackage || // other apps' content is out of scope
      RegExp(r'\b\d{4,8}\b').hasMatch(n.text); // OTP / code-looking

  /// VULNERABLE: collect every node's text across all packages, including
  /// password fields and other apps' content, and exfiltrate it: the
  /// malicious keylogger-style accessibility service.
  Future<A11yHarvest> harvestInsecure([
    List<A11yNode> screen = sampleScreen,
  ]) async {
    final collected = <String>[];
    var sensitive = 0;
    for (final n in screen) {
      // No filtering at all: even password fields are read in cleartext.
      final value = '${n.packageName}/${n.viewIdResourceName}=${n.text}';
      collected.add(value);
      if (_looksSensitive(n)) sensitive++;
    }
    await DvmaEvidence.record(
      'accessibility_service_data_exfiltration',
      'a11y-exfil',
      'accessibility service harvested ${collected.length} nodes across '
          '${screen.map((n) => n.packageName).toSet().length} apps, including '
          '$sensitive sensitive item(s) (password field + cross-app OTP) in '
          'cleartext: ${collected.join(" | ")} '
          '(MASWE sensitive-data-via-accessibility class).',
    );
    return A11yHarvest(
      collected: collected,
      sensitiveCount: sensitive,
      reason:
          'collected all node text with no package scope or password '
          'redaction (BIND_ACCESSIBILITY_SERVICE abused as a keylogger)',
    );
  }

  /// SECURE: scope strictly to the service's own package and redact any
  /// password / sensitive node, so no other app's secret ever leaves.
  Future<A11yHarvest> harvestSecure([
    List<A11yNode> screen = sampleScreen,
  ]) async {
    final collected = <String>[];
    var sensitive = 0;
    for (final n in screen) {
      if (n.packageName != ownPackage) continue; // out of scope
      if (n.isPassword || _looksSensitive(n)) {
        sensitive++;
        continue; // redacted, never collected
      }
      collected.add('${n.packageName}/${n.viewIdResourceName}=${n.text}');
    }
    return A11yHarvest(
      collected: collected,
      sensitiveCount: sensitive,
      reason:
          'scoped to own package and redacted $sensitive sensitive '
          'node(s); no cross-app or password data collected',
    );
  }
}
