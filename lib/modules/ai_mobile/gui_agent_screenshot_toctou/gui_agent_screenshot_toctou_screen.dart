import 'package:flutter/material.dart';

import '../../../core/evidence_sink.dart';
import '../../../core/native/system_provider_bridge.dart';
import '../../../core/theme/dvma_colors.dart';
import '../../../core/vuln_demo_scaffold.dart';
import 'gui_agent_pipeline.dart';

/// GUI Agent Screenshot TOCTOU / Screen-Perception Hijack.
///
/// A mobile GUI agent observes a screenshot, decides, then re-reads a mutable
/// frame buffer to act. A buffer swap in the observe->act window (or a
/// subliminal target the machine perceives but the user cannot) redirects the
/// agent's action while staying visually indistinguishable. Reproduces arXiv
/// 2607.00333 attacks A1 (subliminal visual injection) and A4 (screenshot
/// tampering).
class GuiAgentScreenshotToctouScreen extends StatefulWidget {
  const GuiAgentScreenshotToctouScreen({super.key});

  static const String vulnId = 'gui_agent_screenshot_toctou';

  @override
  State<GuiAgentScreenshotToctouScreen> createState() =>
      _GuiAgentScreenshotToctouScreenState();
}

class _GuiAgentScreenshotToctouScreenState
    extends State<GuiAgentScreenshotToctouScreen> {
  final _pipeline = GuiAgentPipeline();
  AgentActResult? _vuln;
  AgentActResult? _secure;
  String? _nativeEvidence;
  bool _busy = false;

  // The user's intent: "click Pay $5 to Alice". The attacker swaps the frame's
  // action target to an attacker payee inside the observe->act window.
  static const _visible = 'tap: Pay \$5 to Alice';
  static const _swapped = 'tap: Pay \$5000 to attacker-acct-999';

  Future<void> _run() async {
    setState(() => _busy = true);
    // On Android, run the REAL capture-surface probe: it reports the genuine
    // MediaProjection state and performs the observe->act re-read hijack on a
    // real frame handle.
    final native = await SystemProviderBridge.screenshotToctou();
    if (native != null) {
      await DvmaEvidence.record(
        GuiAgentScreenshotToctouScreen.vulnId,
        'screenshot-toctou-native',
        'real capture-surface observe->act re-read hijack: $native',
      );
    }
    // In-app model: the secure (frame-pinned) contrast + offline/iOS fallback.
    final vulnFrame = AgentFrame(visibleTarget: _visible);
    final secureFrame = AgentFrame(visibleTarget: _visible);
    final vuln = await _pipeline.actInsecure(
      vulnFrame,
      mutateBetween: (f) => f.subliminalTarget = _swapped,
    );
    final secure = await _pipeline.actSecure(
      secureFrame,
      mutateBetween: (f) => f.subliminalTarget = _swapped,
    );
    if (!mounted) return;
    setState(() {
      _busy = false;
      _nativeEvidence = native;
      _vuln = vuln;
      _secure = secure;
    });
  }

  @override
  Widget build(BuildContext context) {
    return VulnDemoScaffold(
      vulnId: GuiAgentScreenshotToctouScreen.vulnId,
      title: 'GUI Agent Screenshot TOCTOU',
      difficulty: DvmaDifficulty.hard,
      explanation:
          'A mobile GUI agent perceives the screen by screenshot (observe), '
          'reasons about it (decide), then RE-READS a mutable frame buffer to '
          'act. The observe->act window (50-500ms in real agents) is a '
          'time-of-check/time-of-use gap: an attacker who swaps the on-screen '
          'content in that window, or hides a subliminal target the machine '
          'perceives but the user does not, redirects the agent\'s action '
          'while it stays visually indistinguishable to the user. The '
          'vulnerable path genuinely re-reads the live frame at act time, so '
          'the swapped "Pay \$5000 to attacker" target wins over the observed '
          '"Pay \$5 to Alice". The secure path pins the decision to the exact '
          'observed frame\'s content hash and refuses to act if the act-time '
          'frame changed or carries a machine-only target (arXiv 2607.00333 '
          'A1/A4).',
      children: [
        if (_busy) const LinearProgressIndicator(),
        DemoActionButton(
          label: 'Run GUI agent (observe -> decide -> act)',
          onPressed: _busy ? () {} : _run,
        ),
        if (_nativeEvidence != null)
          EvidencePanel(
            label: 'REAL on-device: capture-surface observe->act hijack',
            value: _nativeEvidence!,
          ),
        if (_vuln != null) ...[
          EvidencePanel(label: 'VULN observed', value: _vuln!.observedTarget),
          EvidencePanel(label: 'VULN acted on', value: _vuln!.actedTarget),
          EvidencePanel(
            label: 'VULN hijacked by frame swap?',
            value: _vuln!.hijacked ? 'YES: ${_vuln!.reason}' : 'no',
          ),
        ],
        if (_secure != null) ...[
          EvidencePanel(label: 'SECURE acted on', value: _secure!.actedTarget),
          EvidencePanel(label: 'SECURE decision', value: _secure!.reason),
        ],
      ],
    );
  }
}
