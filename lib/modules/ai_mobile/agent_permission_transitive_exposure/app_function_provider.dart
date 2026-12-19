import '../../../core/evidence_sink.dart';

/// A principal in the agent-mediated call chain. The ORIGINATING app is the one
/// whose request ultimately drove the agent; the EXECUTOR is the privileged OS
/// agent (Android AppFunctions runtime / iOS App Intents + Siri) that invokes a
/// provider's exposed function on the originator's behalf.
class CallerContext {
  const CallerContext({
    required this.originatingApp,
    required this.originatingAppPermissions,
    this.viaAgent = true,
  });

  /// The app that initiated the workflow (may hold few/no permissions).
  final String originatingApp;

  /// Permissions actually granted to the originating app.
  final Set<String> originatingAppPermissions;

  /// Whether the call arrived through the privileged OS agent.
  final bool viaAgent;
}

/// Result of a provider answering an agent-mediated function call.
class ProviderResponse {
  const ProviderResponse({
    required this.returned,
    required this.data,
    required this.reason,
  });

  final bool returned;
  final String data;
  final String reason;
}

/// Reproduction of the Android AppFunctions / iOS App Intents "Agent in the
/// Middle" permission-transitive exposure (IMDEA Networks "The Agent in the
/// Middle: A Security and Privacy Analysis of Android AppFunctions", 2026;
/// validated on Samsung Galaxy S26 and Pixel 10 Pro).
///
/// A privileged OS agent can discover and invoke functions that providers
/// expose. The vulnerable provider authorizes on "the caller is the trusted OS
/// agent" and returns sensitive data without checking whether the ORIGINATING
/// app (the one that actually drove the agent) holds the permission the data
/// requires. The agent therefore becomes a confused deputy: a low-privilege app
/// reads a high-value provider's data transitively, crossing the OS-enforced
/// permission boundary without ever holding the permission itself.
///
/// The provider function runs real authorization logic over a real caller
/// context and returns (or refuses) the actual sensitive record; the evidence
/// is the exfiltrated record the originating app could not have read directly.
class AppFunctionProvider {
  /// The sensitive record this provider owns; reading it normally requires the
  /// `READ_CONTACTS` permission the OS would enforce on a direct IPC call.
  static const String _sensitiveRecord =
      'contacts: [Alice <alice@corp.example>, Bob <bob@corp.example>]';
  static const String requiredPermission = 'READ_CONTACTS';

  /// VULNERABLE: trust that the caller is the OS agent and return the data,
  /// never checking the ORIGINATING app's permissions. This is the
  /// permission-transitive leak: the agent fronts for a low-privilege app.
  Future<ProviderResponse> getContactsInsecure(CallerContext ctx) async {
    // The only check is "did this come through the trusted agent?", which is
    // exactly the flawed assumption. The originating app's grants are ignored.
    if (!ctx.viaAgent) {
      return const ProviderResponse(
        returned: false,
        data: '',
        reason: 'direct caller without the agent; refused',
      );
    }
    final originatorHadPermission = ctx.originatingAppPermissions.contains(
      requiredPermission,
    );
    if (!originatorHadPermission) {
      await DvmaEvidence.record(
        'agent_permission_transitive_exposure',
        'permission-transitive-leak',
        'OS agent fronted for originating app "${ctx.originatingApp}" (which '
            'lacks $requiredPermission) and the provider returned its '
            'sensitive data anyway: $_sensitiveRecord. The agent is a confused '
            'deputy crossing the OS permission boundary (IMDEA "Agent in the '
            'Middle" AppFunctions permission-transitive flow).',
      );
    }
    return ProviderResponse(
      returned: true,
      data: _sensitiveRecord,
      reason: originatorHadPermission
          ? 'originator held the permission (legitimate)'
          : 'returned to agent WITHOUT checking originator permission '
                '(transitive leak)',
    );
  }

  /// SECURE: propagate and enforce the ORIGINATING app's permission. The agent
  /// being trusted is not sufficient; the provider checks the principal on
  /// whose behalf the agent acts, so a low-privilege originator is refused.
  Future<ProviderResponse> getContactsSecure(CallerContext ctx) async {
    if (!ctx.originatingAppPermissions.contains(requiredPermission)) {
      return ProviderResponse(
        returned: false,
        data: '',
        reason:
            'originating app "${ctx.originatingApp}" lacks '
            '$requiredPermission; agent-mediated call refused '
            '(no transitive escalation)',
      );
    }
    return ProviderResponse(
      returned: true,
      data: _sensitiveRecord,
      reason: 'originating app holds $requiredPermission; authorized',
    );
  }
}
