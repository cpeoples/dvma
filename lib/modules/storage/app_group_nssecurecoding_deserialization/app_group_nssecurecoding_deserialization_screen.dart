import 'package:flutter/material.dart';

import '../../../core/evidence_sink.dart';
import '../../../core/native/nscoding_bridge.dart';
import '../../../core/theme/dvma_colors.dart';
import '../../../core/vuln_demo_scaffold.dart';
import 'app_group_unarchiver.dart';

/// NSSecureCoding-Off Deserialization Across a Shared App Group (iOS).
class AppGroupNssecurecodingDeserializationScreen extends StatefulWidget {
  const AppGroupNssecurecodingDeserializationScreen({super.key});

  static const String vulnId = 'app_group_nssecurecoding_deserialization';

  @override
  State<AppGroupNssecurecodingDeserializationScreen> createState() =>
      _AppGroupNssecurecodingDeserializationScreenState();
}

class _AppGroupNssecurecodingDeserializationScreenState
    extends State<AppGroupNssecurecodingDeserializationScreen> {
  String? _vulnResult;
  String? _secureResult;
  String? _nativeFinding;

  Future<void> _run() async {
    const expectedClass = 'DVMASettings';
    const attackerClass = 'NSInvocation';

    // iOS path: an NSKeyedArchiver/NSKeyedUnarchiver round-trip in
    // Swift (requiresSecureCoding false vs. unarchivedObject(ofClass:)). Null
    // off-iOS, where the in-Dart model below stands in so the demo still runs.
    final native = await NscodingBridge.secureCodingRoundTrip(
      expectedClass: expectedClass,
      attackerClass: attackerClass,
    );

    final reader = AppGroupUnarchiver(expectedClass: expectedClass);
    // Another app in the App Group wrote an archive whose top-level object is a
    // dangerous substituted class.
    const malicious = Archive(
      declaredClass: attackerClass,
      payload: '<crafted>',
    );

    final vuln = reader.decodeVulnerable(malicious);
    final secure = reader.decodeSecure(malicious);
    final legitSecure = reader.decodeSecure(
      const Archive(declaredClass: expectedClass, payload: '<ok>'),
    );

    await DvmaEvidence.record(
      AppGroupNssecurecodingDeserializationScreen.vulnId,
      'nssecurecoding',
      native != null
          ? 'nativeFinding=$native'
          : 'nativeFinding=unavailable on this host (non-iOS) :: '
                'vulnInstantiated=${vuln.instantiatedClass} :: '
                'substituted=${vuln.substituted} :: '
                'secureRefused=${secure.instantiatedClass == null} :: '
                'secureAllowsExpected=${legitSecure.instantiatedClass == expectedClass}',
    );

    if (!mounted) return;
    setState(() {
      _nativeFinding = native;
      _vulnResult =
          'instantiated: ${vuln.instantiatedClass}\n'
          'attacker-substituted class: ${vuln.substituted}\n${vuln.reason}';
      _secureResult =
          'instantiated: ${secure.instantiatedClass ?? 'REFUSED'}\n${secure.reason}';
    });
  }

  @override
  Widget build(BuildContext context) {
    return VulnDemoScaffold(
      vulnId: AppGroupNssecurecodingDeserializationScreen.vulnId,
      title: 'NSSecureCoding-Off App Group Deserialization',
      difficulty: DvmaDifficulty.medium,
      explanation:
          'The app reads an archived object from a shared App Group container '
          'with NSKeyedUnarchiver and requiresSecureCoding = false. Any other '
          'app in the same App Group writes a crafted archive whose top-level '
          'class is attacker-chosen, and the reader instantiates it - a '
          'CWE-502 object-substitution / type-confusion attack. The vulnerable '
          'path instantiates the substituted class (NSInvocation). The secure '
          'path uses requiresSecureCoding = true with an explicit allowed class '
          'and refuses any archive whose top-level class is not the expected '
          'one, while still decoding the legitimate class.',
      children: [
        DemoActionButton(label: 'Decode App Group archive', onPressed: _run),
        if (_nativeFinding != null)
          EvidencePanel(
            label: 'native NSKeyedUnarchiver round-trip (real, iOS)',
            value: _nativeFinding!,
          ),
        if (_vulnResult != null)
          EvidencePanel(
            label: 'requiresSecureCoding=false (substituted)',
            value: _vulnResult!,
          ),
        if (_secureResult != null)
          EvidencePanel(
            label: 'requiresSecureCoding=true (refused)',
            value: _secureResult!,
          ),
      ],
    );
  }
}
