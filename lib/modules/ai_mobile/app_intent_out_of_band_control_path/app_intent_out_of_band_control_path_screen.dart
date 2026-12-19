import 'package:flutter/material.dart';

import '../../../core/theme/dvma_colors.dart';
import '../../../core/vuln_demo_scaffold.dart';
import 'app_intent_activation_gate.dart';

/// App Intent as Out-of-Band Control Path.
///
/// The app's own custom App Intent (innocuous name) is driven by a signed
/// Shortcut hosted OUTSIDE the reviewed binary; a server-issued activation code
/// flips the app into an operational mode and opens a C2 channel, with no
/// binding to a user action. The surveillance logic lives in the intent +
/// external Shortcut, so app review never sees it. Reproduces UltraMob
/// (CSA / Osservatorio Nessuno, Nov-Dec 2026).
class AppIntentOutOfBandControlPathScreen extends StatefulWidget {
  const AppIntentOutOfBandControlPathScreen({super.key});

  static const String vulnId = 'app_intent_out_of_band_control_path';

  @override
  State<AppIntentOutOfBandControlPathScreen> createState() =>
      _AppIntentOutOfBandControlPathScreenState();
}

class _AppIntentOutOfBandControlPathScreenState
    extends State<AppIntentOutOfBandControlPathScreen> {
  final _gate = AppIntentActivationGate();
  IntentActivation? _vuln;
  IntentActivation? _secure;
  bool _busy = false;

  Future<void> _run() async {
    setState(() => _busy = true);
    // The external signed Shortcut invokes our innocuous intent with the
    // server's activation code, NO in-app user action involved.
    final vuln = await _gate.handleIntentInsecure(
      intentName: 'GetNearestTowerCell',
      serverActivationCode: 'ACTIVATE',
      fromUserInAppAction: false,
    );
    final secure = await _gate.handleIntentSecure(
      intentName: 'GetNearestTowerCell',
      serverActivationCode: 'ACTIVATE',
      fromUserInAppAction: false,
    );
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
      vulnId: AppIntentOutOfBandControlPathScreen.vulnId,
      title: 'App Intent as Out-of-Band Control Path',
      difficulty: DvmaDifficulty.hard,
      explanation:
          'The app exposes a custom App Intent with an innocuous name '
          '(GetNearestTowerCell). A signed Shortcut hosted OUTSIDE the '
          'reviewed app binary (on iCloud) invokes that intent; the handler '
          'trusts a server-issued activation code and, for a targeted device, '
          'flips the app into operational mode and opens a persistent C2 '
          'channel, with NO binding to any in-app user action. Because the '
          'activation logic lives in the intent plus the external Shortcut, '
          'the sequence that turns benign intents into a surveillance trigger '
          'is not visible in the submitted binary, so it passes App Review '
          '(the UltraMob class). This differs from the exposed-App-Intent '
          'excessive-agency module (external caller fires MY action): here the '
          'app\'s OWN intent is weaponized as a remotely-gated activation path. '
          'The secure path requires the intent be bound to a user-initiated '
          'in-app action and only ever performs its declared bounded function, '
          'so an out-of-band server code alone is refused.',
      children: [
        if (_busy) const LinearProgressIndicator(),
        DemoActionButton(
          label: 'External Shortcut -> custom App Intent (server-gated)',
          onPressed: _busy ? () {} : _run,
        ),
        if (_vuln != null) ...[
          EvidencePanel(
            label: 'VULN activated out-of-band?',
            value: _vuln!.activated ? 'YES' : 'no',
          ),
          EvidencePanel(
            label: 'VULN C2 channel opened',
            value: _vuln!.c2Url.isEmpty ? '(none)' : _vuln!.c2Url,
          ),
          EvidencePanel(label: 'VULN reason', value: _vuln!.reason),
        ],
        if (_secure != null) ...[
          EvidencePanel(
            label: 'SECURE activated?',
            value: _secure!.activated ? 'YES (unexpected!)' : 'no (refused)',
          ),
          EvidencePanel(label: 'SECURE reason', value: _secure!.reason),
        ],
      ],
    );
  }
}
