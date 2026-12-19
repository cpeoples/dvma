import 'package:flutter/material.dart';

import '../../../core/evidence_sink.dart';
import '../../../core/theme/dvma_colors.dart';
import '../../../core/vuln_demo_scaffold.dart';
import 'agent_shell_orchestrator.dart';

/// Agent Host-Side Command Injection (device/model text -> host shell).
///
/// A split-architecture mobile agent concatenates model/VLM-derived text into a
/// shell string and runs it with a real shell (shell=True / execSync(string)),
/// so a command separator in the attacker-influenced text runs a second,
/// attacker-chosen command. Reproduces arXiv 2607.00333 attack A7, the
/// claude-in-mobile standalone-`&` denylist bypass, and CVE-2026-35394.
class AgentHostSideCommandInjectionScreen extends StatefulWidget {
  const AgentHostSideCommandInjectionScreen({super.key});

  static const String vulnId = 'agent_host_side_command_injection';

  @override
  State<AgentHostSideCommandInjectionScreen> createState() =>
      _AgentHostSideCommandInjectionScreenState();
}

class _AgentHostSideCommandInjectionScreenState
    extends State<AgentHostSideCommandInjectionScreen> {
  final _input = TextEditingController();
  AgentShellOrchestrator? _orch;
  ShellDispatch? _vuln;
  ShellDispatch? _secure;
  bool _busy = false;

  Future<AgentShellOrchestrator> _orchestrator() async {
    final dir = await DvmaEvidence.artifactDirPath();
    return _orch ??= AgentShellOrchestrator(dir);
  }

  @override
  void initState() {
    super.initState();
    // Pre-fill with the exact injected text an agent would transcribe from a
    // malicious on-screen label: a benign device action + standalone `&` +
    // attacker's host command. Shown so the trainee sees the bypass payload.
    _orchestrator().then((o) {
      if (mounted) _input.text = o.craftInjectedText();
    });
  }

  Future<void> _run() async {
    setState(() => _busy = true);
    final o = await _orchestrator();
    final vuln = await o.dispatchInsecure(_input.text);
    final secure = await o.dispatchSecure(_input.text);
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
      vulnId: AgentHostSideCommandInjectionScreen.vulnId,
      title: 'Agent Host-Side Command Injection',
      difficulty: DvmaDifficulty.hard,
      explanation:
          'A split-architecture mobile agent (host orchestrator + on-device '
          'actuator) builds a shell command by concatenating model/VLM-derived '
          'text into a string and runs it through a REAL shell (`sh -c`, the '
          'analogue of subprocess.run(shell=True) / execSync(string)). Shell '
          'metacharacters in the attacker-influenced text are interpreted by '
          'the host, so a command separator runs a second, attacker-chosen '
          'command. The vulnerable path copies claude-in-mobile\'s denylist, '
          'which blocks `;`, `&&`, `||`, `\$()` and redirects but MISSES a '
          'standalone `&`, injection-equivalent to `;`. The injected '
          '`& touch <proof>` really executes and creates a file on disk (real '
          'command execution, proven by the artifact). The secure path never '
          'builds a shell string: it runs a fixed program with an argv list '
          '(execFile-style), so metacharacters are inert data. '
          '(Reproduction runs in the app sandbox; see the module doc for the '
          'device->host trust-boundary note; the injection + bypass are '
          'identical to arXiv 2607.00333 A7 / CVE-2026-35394.)',
      children: [
        TextField(
          controller: _input,
          maxLines: 2,
          decoration: const InputDecoration(
            labelText: 'Model/VLM-derived text the agent transcribes',
          ),
        ),
        if (_busy) const LinearProgressIndicator(),
        DemoActionButton(
          label: 'Run agent orchestrator (shell=True vs execFile)',
          onPressed: _busy ? () {} : _run,
        ),
        if (_vuln != null) ...[
          EvidencePanel(
            label: 'VULN built command (string -> sh -c)',
            value: _vuln!.builtCommand,
          ),
          EvidencePanel(
            label: 'VULN reached real shell?',
            value: _vuln!.reachedShell ? 'YES' : 'no (${_vuln!.reason})',
          ),
          EvidencePanel(
            label: 'VULN injected command executed?',
            value: _vuln!.injectedArtifactExisted
                ? 'YES: proof file created: ${_vuln!.injectedArtifactPath}'
                : 'no',
          ),
        ],
        if (_secure != null) ...[
          EvidencePanel(label: 'SECURE decision', value: _secure!.reason),
          EvidencePanel(
            label: 'SECURE injected command executed?',
            value: _secure!.injectedArtifactExisted
                ? 'YES (unexpected!)'
                : 'no: argv execution, metacharacters inert',
          ),
        ],
      ],
    );
  }
}
