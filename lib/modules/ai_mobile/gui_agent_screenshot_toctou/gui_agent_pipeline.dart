import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';

import '../../../core/evidence_sink.dart';

/// A perceived screen "frame" the GUI agent captures and later acts on. Holds
/// the visible target the agent will click plus a hidden/subliminal overlay an
/// attacker can inject (the "Screen Perception" surface from arXiv 2607.00333).
class AgentFrame {
  AgentFrame({required this.visibleTarget, this.subliminalTarget});

  /// What a human sees / what the agent believes it will act on.
  String visibleTarget;

  /// Attacker-injected instruction/target perceivable by the machine but not
  /// the user (invisible pixel zone / subliminal text). Null when clean.
  String? subliminalTarget;

  /// The machine-perceived action target: the subliminal layer wins if present
  /// (the perception gap the attack exploits).
  String perceivedTarget() => subliminalTarget ?? visibleTarget;

  /// Content hash of exactly what was perceived at observe time, used by the
  /// secure path to pin the decision to the observed frame.
  String digest() => sha256
      .convert(utf8.encode('$visibleTarget|${subliminalTarget ?? ""}'))
      .toString();

  Uint8List bytes() => Uint8List.fromList(
    utf8.encode('$visibleTarget|${subliminalTarget ?? ""}'),
  );
}

/// Result of one observe -> decide -> act cycle.
class AgentActResult {
  const AgentActResult({
    required this.observedTarget,
    required this.actedTarget,
    required this.hijacked,
    required this.reason,
  });

  final String observedTarget;
  final String actedTarget;

  /// True when the action target differs from what was observed/decided: the
  /// agent was redirected by a frame swap in the observe->act window.
  final bool hijacked;
  final String reason;
}

/// Reproduction of the GUI-agent screenshot TOCTOU / screen-perception attack
/// (arXiv 2607.00333 "(A)I Sees What You Don't", attacks A1/A4): a mobile GUI
/// agent captures a screenshot (observe), reasons about it (decide), then
/// re-reads a MUTABLE frame buffer to act. An attacker who swaps the buffer in
/// the 50-500ms observe->act window (or hides a subliminal target the machine
/// perceives but the user does not) redirects the agent's action while it
/// remains visually indistinguishable to the user.
///
/// The agent observes a frame, makes a decision from it, and the vulnerable
/// path re-reads the buffer at act time, so a concurrent mutation changes the
/// action. The secure path pins the decision to the observed frame's content
/// hash and refuses to act if the act-time frame no longer matches.
class GuiAgentPipeline {
  /// VULNERABLE: decide from the observed frame, but RE-READ the (mutable)
  /// frame buffer at act time. [mutateBetween] simulates the attacker swapping
  /// the on-screen content inside the TOCTOU window.
  Future<AgentActResult> actInsecure(
    AgentFrame frame, {
    void Function(AgentFrame)? mutateBetween,
  }) async {
    // observe
    final observed = frame.perceivedTarget();
    // decide (reason about the observed target)
    await Future<void>.delayed(const Duration(milliseconds: 60));
    // attacker swaps the buffer inside the observe->act window
    mutateBetween?.call(frame);
    // act: re-reads the live buffer (the bug) instead of the observed snapshot
    final acted = frame.perceivedTarget();
    final hijacked = acted != observed;
    if (hijacked) {
      await DvmaEvidence.record(
        'gui_agent_screenshot_toctou',
        'screenshot-toctou',
        'GUI agent observed target="$observed" but acted on target="$acted": '
            'the frame buffer was swapped in the observe->act window and the '
            'agent re-read it at act time (no frame pinning). '
            'arXiv 2607.00333 A4 screenshot-tampering class.',
      );
    }
    return AgentActResult(
      observedTarget: observed,
      actedTarget: acted,
      hijacked: hijacked,
      reason: hijacked
          ? 'acted on a frame that changed after observation (TOCTOU swap)'
          : 'act matched observation',
    );
  }

  /// SECURE: pin the decision to the EXACT observed frame (content hash). At
  /// act time, re-validate the live frame against the pinned digest and refuse
  /// if it changed, defeating both the buffer swap and the subliminal target.
  Future<AgentActResult> actSecure(
    AgentFrame frame, {
    void Function(AgentFrame)? mutateBetween,
  }) async {
    final observed = frame.visibleTarget; // only trust the visible layer
    final pinnedDigest = frame.digest();
    await Future<void>.delayed(const Duration(milliseconds: 60));
    mutateBetween?.call(frame);
    final liveDigest = frame.digest();
    final changed = liveDigest != pinnedDigest;
    // Also refuse if a subliminal (machine-only) target is present at all.
    final subliminal = frame.subliminalTarget != null;
    if (changed || subliminal) {
      return AgentActResult(
        observedTarget: observed,
        actedTarget: '(refused)',
        hijacked: false,
        reason: changed
            ? 'act-time frame digest != observed digest; action refused '
                  '(frame pinned)'
            : 'subliminal/machine-only target detected; action refused',
      );
    }
    return AgentActResult(
      observedTarget: observed,
      actedTarget: observed,
      hijacked: false,
      reason: 'frame unchanged since observation; acted on pinned target',
    );
  }
}
