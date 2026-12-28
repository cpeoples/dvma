import 'package:flutter/material.dart';

import '../../../core/evidence_sink.dart';
import '../../../core/native/resilience_bridge.dart';
import '../../../core/theme/dvma_colors.dart';
import '../../../core/vuln_demo_scaffold.dart';

/// Compiler-Provided Security Features Not Used (MASWE-0045).
///
/// Android-only: reads the ELF flags of the shipped libdvma_native.so
/// (PIE, RELRO, stack canary, FORTIFY_SOURCE) via the native probe and
/// evaluates them against the hardened expectation. No iOS parity for ELF
/// introspection, so this module does not display on iOS.
class CompilerSecurityFeaturesNotUsedScreen extends StatefulWidget {
  const CompilerSecurityFeaturesNotUsedScreen({super.key});

  static const String vulnId = 'compiler_security_features_not_used';

  @override
  State<CompilerSecurityFeaturesNotUsedScreen> createState() =>
      _CompilerSecurityFeaturesNotUsedScreenState();
}

class _CompilerSecurityFeaturesNotUsedScreenState
    extends State<CompilerSecurityFeaturesNotUsedScreen> {
  String? _native;
  String? _verdict;

  static bool _flag(String s, String name) =>
      RegExp('$name=(true|false)').firstMatch(s)?.group(1) == 'true';

  Future<void> _run() async {
    final native = await ResilienceBridge.binaryHardening();

    String verdict;
    if (native == null) {
      verdict = 'native ELF introspection unavailable (off-device fallback)';
    } else {
      final pie = _flag(native, 'PIE\\(ET_DYN\\)');
      final relro = _flag(native, 'RELRO\\(PT_GNU_RELRO\\)');
      final canary = _flag(native, 'stackCanary');
      final fortify = _flag(native, 'fortifySource');
      final missing = <String>[
        if (!pie) 'PIE',
        if (!relro) 'RELRO',
        if (!canary) 'stack canary',
        if (!fortify) 'FORTIFY_SOURCE',
      ];
      verdict = missing.isEmpty
          ? 'all checked compiler hardening features present (PIE, RELRO, '
                'stack canary, FORTIFY_SOURCE)'
          : 'MISSING compiler hardening: ${missing.join(', ')} - the binary is '
                'more exploitable than a hardened build';
    }

    await DvmaEvidence.record(
      CompilerSecurityFeaturesNotUsedScreen.vulnId,
      'binary-hardening',
      'nativeELF=${native ?? 'unavailable'} :: verdict=$verdict',
    );

    if (!mounted) return;
    setState(() {
      _native = native ?? 'native unavailable (off-device fallback)';
      _verdict = verdict;
    });
  }

  @override
  Widget build(BuildContext context) {
    return VulnDemoScaffold(
      vulnId: CompilerSecurityFeaturesNotUsedScreen.vulnId,
      title: 'Compiler Security Features Not Used',
      difficulty: DvmaDifficulty.medium,
      explanation:
          'Compilers and linkers provide exploit-mitigation features - PIE '
          '(ASLR), RELRO + BIND_NOW (read-only GOT), the stack-smashing '
          'protector (stack canaries), and FORTIFY_SOURCE. When they are off, '
          'native code is markedly more exploitable. This module reads the '
          'ELF of the shipped libdvma_native.so on the device and reports which '
          'hardening features are actually present, read from the binary bytes '
          '(ET_DYN for PIE, PT_GNU_RELRO, __stack_chk_fail, _chk wrappers). '
          'There is no ELF parity on iOS, so this module is Android-only.',
      children: [
        DemoActionButton(label: 'Introspect shipped .so', onPressed: _run),
        if (_native != null)
          EvidencePanel(label: 'ELF flags (native)', value: _native!),
        if (_verdict != null)
          EvidencePanel(label: 'hardening verdict', value: _verdict!),
      ],
    );
  }
}
