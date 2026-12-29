import 'package:flutter/material.dart';

import '../../../core/evidence_sink.dart';
import '../../../core/native/platform_real_bridge.dart';
import '../../../core/theme/dvma_colors.dart';
import '../../../core/vuln_demo_scaffold.dart';

/// FIDO: URI Scheme Hijack (CVE-2024-9956 class).
///
/// The native probe resolves a `fido:` VIEW intent
/// against the live installed-app set via `PackageManager`, and reports the
/// resolver list, the OS-chosen handler, and whether a non-Credential
/// Manager claimant is present (the hijack condition). The companion attacker
/// app (`com.dvma.attacker`) registers the same scheme, so with it installed
/// the resolver set contains an untrusted claimant. Android-only, no Dart model.
class FidoUriSchemeHijackScreen extends StatefulWidget {
  const FidoUriSchemeHijackScreen({super.key});

  static const String vulnId = 'fido_uri_scheme_hijack';

  @override
  State<FidoUriSchemeHijackScreen> createState() =>
      _FidoUriSchemeHijackScreenState();
}

class _FidoUriSchemeHijackScreenState extends State<FidoUriSchemeHijackScreen> {
  String? _nativeResult;

  Future<void> _run() async {
    final native = await PlatformRealBridge.fidoSchemeResolution();

    await DvmaEvidence.record(
      FidoUriSchemeHijackScreen.vulnId,
      'fido-scheme-hijack',
      native ??
          'unavailable (real PackageManager resolution runs on Android only)',
    );

    if (!mounted) return;
    setState(() {
      _nativeResult =
          native ??
          'This is a real PackageManager scheme-resolution check; run it on the '
              'Android device to see which apps claim the fido: scheme.';
    });
  }

  @override
  Widget build(BuildContext context) {
    return VulnDemoScaffold(
      vulnId: FidoUriSchemeHijackScreen.vulnId,
      title: 'FIDO: URI Scheme Hijack',
      difficulty: DvmaDifficulty.hard,
      explanation:
          'A security-key handoff routed through a custom URI scheme (fido:/) '
          'is resolved to whichever app claimed the scheme, with no check of '
          'the handler identity. A malicious app that also registers the scheme '
          'intercepts the assertion handoff. This module performs the '
          'check: it queries PackageManager for every app that resolves a fido: '
          'VIEW intent on this device, shows the OS-chosen handler, and reports '
          'whether an untrusted (non-CredentialManager) claimant is present - '
          'the hijack condition. Install the companion attacker app to see it '
          'appear as a real competing claimant. The result below is read from '
          'the live installed-app set.',
      children: [
        DemoActionButton(
          label: 'Resolve fido: handoff (real PackageManager)',
          onPressed: _run,
        ),
        if (_nativeResult != null)
          EvidencePanel(
            label: 'fido: scheme resolution (native)',
            value: _nativeResult!,
          ),
      ],
    );
  }
}
