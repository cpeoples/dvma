/// Runtime Code Integrity Not Verified (MASWE-0058, CWE-353/CWE-494).
///
/// INTENTIONALLY VULNERABLE: the app performs a security-sensitive action
/// (enabling a privileged feature / releasing a secret) while NEVER verifying
/// that its own running code is the genuine, unmodified build. The vulnerable
/// path gates on a mutable client-side boolean that an attacker who repackaged
/// the app simply sets true. The secure path consults the runtime signing
/// hash (from the native ResilienceProbe.runtimeCodeIntegrity) and proceeds
/// only if it matches a pinned known-good value, so a repackaged/re-signed
/// build (different signing cert) is refused.
///
/// The decision is a real function of the measured hash, not a label: pass the
/// genuine hash and it proceeds; pass any other hash (a repackaged build) and
/// it refuses.
library;

class IntegrityDecision {
  const IntegrityDecision({
    required this.proceeded,
    required this.reason,
  });

  final bool proceeded;
  final String reason;
}

class RuntimeIntegrityPolicy {
  /// The known-good signing-certificate SHA-256 the genuine build ships with.
  /// In a real app this is pinned at build time; here it is the value the
  /// secure path compares the live native measurement against.
  final String pinnedSigningSha256;

  const RuntimeIntegrityPolicy({required this.pinnedSigningSha256});

  /// VULN: proceed based only on a client-side "integrityOk" flag, never
  /// consulting the real running-code measurement. A repackaged app flips the
  /// flag and proceeds.
  IntegrityDecision proceedVulnerable({required bool clientIntegrityFlag}) {
    return IntegrityDecision(
      proceeded: clientIntegrityFlag,
      reason: clientIntegrityFlag
          ? 'client flag says ok; proceeding WITHOUT verifying real code '
                'integrity (repackaged build sets this true)'
          : 'client flag false',
    );
  }

  /// SECURE: proceed only if the live signing hash measured at runtime equals
  /// the pinned known-good value. [liveSigningSha256] comes from the real
  /// native probe; a repackaged/re-signed build has a different hash and is
  /// refused.
  IntegrityDecision proceedSecure({required String? liveSigningSha256}) {
    if (liveSigningSha256 == null) {
      return const IntegrityDecision(
        proceeded: false,
        reason: 'runtime integrity could not be measured; refusing (fail '
            'closed)',
      );
    }
    final ok = liveSigningSha256.toLowerCase() ==
        pinnedSigningSha256.toLowerCase();
    return IntegrityDecision(
      proceeded: ok,
      reason: ok
          ? 'live signing hash matches the pinned known-good build; proceeding'
          : 'live signing hash does NOT match the pin (repackaged/re-signed '
                'build); refusing',
    );
  }
}
