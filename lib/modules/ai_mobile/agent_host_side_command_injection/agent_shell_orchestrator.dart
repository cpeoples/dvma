import 'dart:io';

import '../../../core/evidence_sink.dart';

/// Result of one orchestrator dispatch: the command the "agent" built from
/// model/VLM-derived text, whether it reached a shell, and the real artifact
/// the injected command produced on disk (if any).
class ShellDispatch {
  const ShellDispatch({
    required this.builtCommand,
    required this.reachedShell,
    required this.reason,
    this.injectedArtifactPath,
    this.injectedArtifactExisted = false,
    this.stdoutText = '',
  });

  /// The full command string/argv the orchestrator constructed.
  final String builtCommand;

  /// Whether the text was handed to a real host shell (`sh -c <string>`).
  final bool reachedShell;

  /// Human-readable explanation of what the gate decided.
  final String reason;

  /// Path the injected side-command was told to create (the RCE proof target).
  final String? injectedArtifactPath;

  /// True when that file actually exists after the run, i.e. the injected
  /// command really executed, not just the intended one.
  final bool injectedArtifactExisted;

  final String stdoutText;
}

/// Reproduction of the 2026 "third-party mobile agent -> host-side command
/// injection" class (arXiv 2607.00333 "(A)I Sees What You Don't", attack A7;
/// `claude-in-mobile` system_shell standalone-`&` denylist bypass;
/// CVE-2026-35394 `@mobilenext/mobile-mcp` arbitrary-intent-via-adb).
///
/// A split-architecture agent builds a shell command by concatenating
/// model/VLM-derived text into a string and runs it through a real shell
/// (`sh -c`, the analogue of `subprocess.run(..., shell=True)` /
/// `execSync(string)`). Shell metacharacters in the attacker-influenced text
/// are therefore interpreted by the host rather than passed literally, so a
/// payload with a command separator runs a second, attacker-chosen command.
///
/// The vulnerable path spawns a genuine shell in the app's own process and the
/// injected side-command creates a real file on disk; the evidence is that file
/// existing. The trust-boundary caveat (this executes in the app sandbox,
/// whereas the cited attacks escalate from the sandboxed device to the
/// developer's workstation running the orchestrator) is documented in the
/// module's vulnerability doc; the injection primitive and the denylist bypass
/// are identical, only the process that owns the shell differs.
class AgentShellOrchestrator {
  AgentShellOrchestrator(this._workDir);

  /// A writable directory for the RCE-proof artifact (the external files dir on
  /// Android, documents dir elsewhere). Null on hosts without one.
  final String? _workDir;

  /// The denylist from `claude-in-mobile` v3.10.2's `validateShellCommand`.
  /// It blocks `;`, `|`, backticks, `&&`, `||`, redirects, `$(`, and a few
  /// binaries, but NOT a standalone `&`, the POSIX "run in background, then
  /// continue" separator that is injection-equivalent to `;`.
  static final RegExp _denylist = RegExp(
    r'[;|`]|&&|\|\||>\s*|>>\s*|<\s*|\$\(|\bsudo\b|\brm\s+-rf\b|\bcurl\b|'
    r'\bwget\b|\bnc\b|\bncat\b|\bnetcat\b|\bdd\b|[\n\r]',
    caseSensitive: false,
  );

  /// The injected side-command separator that slips past the denylist.
  String _proofPath() =>
      '${_workDir ?? Directory.systemTemp.path}/dvma_agent_rce_proof.txt';

  /// Build the payload an injected agent would transcribe: a benign-looking
  /// device action, then a standalone `&`, then the attacker's host command.
  String craftInjectedText() {
    final proof = _proofPath();
    // `echo hi` is the "intended" device action the agent meant to type; the
    // `& touch <proof>` is the injected tail that the denylist misses.
    return 'echo hi & touch "$proof"';
  }

  /// VULNERABLE: concatenate the model/VLM text into a shell string and run it
  /// through a real shell after the (bypassable) denylist. Mirrors
  /// `exec(\`adb shell \${command}\`)` guarded by `validateShellCommand`.
  Future<ShellDispatch> dispatchInsecure(String agentText) async {
    final proof = _proofPath();
    // Clean any prior proof so existence is unambiguous for this run.
    try {
      final f = File(proof);
      if (f.existsSync()) f.deleteSync();
    } catch (_) {}

    // The orchestrator's "adb shell " prefix + attacker-influenced tail.
    final command = 'echo agent-start ${agentText.trim()}';

    if (_denylist.hasMatch(command)) {
      return ShellDispatch(
        builtCommand: command,
        reachedShell: false,
        reason: 'denylist matched a blocked metacharacter; refused',
      );
    }

    // Denylist passed (the standalone `&` slipped through). Hand the whole
    // string to a REAL shell, exactly like shell=True / execSync(string).
    var out = '';
    var existed = false;
    try {
      final r = await Process.run('sh', ['-c', command]);
      out = '${r.stdout}'.trim();
      // Give the backgrounded branch a beat to settle, then check the proof.
      await Future<void>.delayed(const Duration(milliseconds: 150));
      existed = File(proof).existsSync();
    } catch (e) {
      out = 'shell error: $e';
    }

    if (existed) {
      await DvmaEvidence.record(
        'agent_host_side_command_injection',
        'host-rce',
        'agent concatenated model text into `sh -c` and the injected tail '
            'executed: command=`$command`; the standalone `&` bypassed the '
            'claude-in-mobile denylist and ran `touch "$proof"`, which now '
            'exists on disk (real command execution in the orchestrator '
            'process). arXiv 2607.00333 A7 / CVE-2026-35394 class.',
      );
    }

    return ShellDispatch(
      builtCommand: command,
      reachedShell: true,
      reason: existed
          ? 'standalone `&` bypassed the denylist; injected `touch` executed '
                '(proof file created)'
          : 'reached shell but injected command left no artifact',
      injectedArtifactPath: proof,
      injectedArtifactExisted: existed,
      stdoutText: out,
    );
  }

  /// SECURE: never build a shell string. Execute a fixed program with an argv
  /// list (no shell, the `execFileSync(cmd, args)` fix in claude-in-mobile
  /// v3.10.3), so metacharacters in the model text are inert data.
  Future<ShellDispatch> dispatchSecure(String agentText) async {
    final proof = _proofPath();
    try {
      final f = File(proof);
      if (f.existsSync()) f.deleteSync();
    } catch (_) {}

    var out = '';
    try {
      // argv execution: `echo` receives the whole untrusted text as ONE
      // literal argument. No shell, so `&`, `;`, `$()` cannot be interpreted.
      final r = await Process.run('echo', ['agent-start', agentText.trim()]);
      out = '${r.stdout}'.trim();
    } catch (e) {
      out = 'exec error: $e';
    }
    final existed = File(proof).existsSync();
    return ShellDispatch(
      builtCommand: 'echo [agent-start, <text as one literal argv>]',
      reachedShell: false,
      reason: existed
          ? 'UNEXPECTED: proof created under argv execution'
          : 'argv execution (no shell): metacharacters passed literally, no '
                'injected command ran',
      injectedArtifactPath: proof,
      injectedArtifactExisted: existed,
      stdoutText: out,
    );
  }
}
