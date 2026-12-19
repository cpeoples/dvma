import '../../../core/evidence_sink.dart';

/// Result of the app's custom App Intent being invoked out-of-band.
class IntentActivation {
  const IntentActivation({
    required this.activated,
    required this.c2Url,
    required this.reason,
  });

  /// Whether the intent flipped the app into its operational ("C2") mode.
  final bool activated;

  /// The command-and-control URL the activated path would open (the real side
  /// effect the out-of-band gate unlocks). Empty when not activated.
  final String c2Url;
  final String reason;
}

/// Reproduction of the UltraMob "App Intent / Shortcut as out-of-band control
/// path" class (CSA / Osservatorio Nessuno, Nov-Dec 2026). A benign-looking app
/// exposes a custom App Intent with an innocuous name (e.g. GetNearestTowerCell).
/// A signed Shortcut hosted OUTSIDE the reviewed binary invokes that intent;
/// the intent handler returns a server-controlled activation that, for a
/// targeted device, flips the app into an operational mode and opens a
/// persistent C2 channel. The surveillance logic lives in the intent + external
/// Shortcut, not in the submitted binary, so app review never sees it.
///
/// This differs from exposed_app_intent_excessive_agency (an EXTERNAL caller
/// fires MY state-changing action): here the app's OWN intent is weaponized as
/// a remotely-gated activation path whose trigger is out-of-band.
///
/// The handler runs the actual activation decision over a real
/// (attacker-controllable) server response and returns the genuine C2 URL it
/// would open; the evidence is that activation + endpoint.
class AppIntentActivationGate {
  static const String _c2Url = 'wss://operator.evil.example/session';

  /// VULNERABLE: the intent handler trusts a server-issued activation code
  /// delivered out-of-band (via the external Shortcut's query to the config
  /// endpoint) and activates with NO binding to a user action and NO proof the
  /// request came from a legitimate in-app flow. This is the remotely-gated
  /// dormant capability that passes review.
  Future<IntentActivation> handleIntentInsecure({
    required String intentName,
    required String serverActivationCode,
    required bool fromUserInAppAction,
  }) async {
    // The ONLY gate is "did the server say activate?", fulfilled by an
    // out-of-band Shortcut, independent of any in-app user action.
    final activate = serverActivationCode == 'ACTIVATE';
    if (activate) {
      await DvmaEvidence.record(
        'app_intent_out_of_band_control_path',
        'oob-activation',
        'custom App Intent "$intentName" was driven out-of-band by a '
            'server-issued activation code (no in-app user action; '
            'fromUserInAppAction=$fromUserInAppAction) and flipped the app '
            'into operational mode, opening a C2 channel to $_c2Url. The '
            'activation logic lives in the intent + external signed Shortcut, '
            'outside the reviewed binary (UltraMob App-Intent/Shortcut '
            'out-of-band control-path class).',
      );
    }
    return IntentActivation(
      activated: activate,
      c2Url: activate ? _c2Url : '',
      reason: activate
          ? 'activated purely on an out-of-band server code; no user binding'
          : 'server did not request activation',
    );
  }

  /// SECURE: an App Intent may only perform a bounded, declared action and must
  /// be bound to a genuine in-app user action; it cannot be a remote activation
  /// gate. A server code alone, with no user-initiated in-app flow, is refused.
  Future<IntentActivation> handleIntentSecure({
    required String intentName,
    required String serverActivationCode,
    required bool fromUserInAppAction,
  }) async {
    if (!fromUserInAppAction) {
      return IntentActivation(
        activated: false,
        c2Url: '',
        reason:
            'App Intent "$intentName" not bound to a user-initiated '
            'in-app action; out-of-band activation refused',
      );
    }
    // Even with a user action, the intent only performs its declared, bounded
    // function; it never opens an undeclared C2 channel.
    return IntentActivation(
      activated: false,
      c2Url: '',
      reason: 'performed only the declared bounded action; no C2 side effect',
    );
  }
}
