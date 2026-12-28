/// Certificate Transparency Not Enforced helper (Android 17 default-on class).
///
/// INTENTIONALLY VULNERABLE (CWE-295): Certificate Transparency (CT) requires
/// that certificates be published to public, append-only logs and that clients
/// demand signed certificate timestamps (SCTs) proving publication. Android 17
/// enables CT enforcement by default for apps targeting API 36, so a
/// mis-issued certificate that was never logged is rejected. An app that opts
/// its endpoints OUT of CT (the historical default) accepts a leaf with no
/// valid SCTs, so an unlogged mis-issuance leaves no trace.
///
/// Honest limitation modeled here: CT is a DETECTION control, not a
/// fail-closed MITM defense. An attacker who logs their OWN rogue certificate
/// presents valid SCTs and still connects; you only learn of it by monitoring
/// the logs for your domains and acting on an alert. So CT complements - it
/// does not replace - a narrow trust anchor.
///
/// This is an offline + deterministic SIMULATION. A presented [SctLeaf] carries
/// how many valid SCTs it embeds and whether those SCTs came from a rogue,
/// attacker-operated logging of their own certificate. The vulnerable
/// [validate] ignores SCTs entirely (CT disabled). The secure [validateSafe]
/// requires the Android-default minimum of valid SCTs.
library;

/// A leaf certificate and its Certificate Transparency posture.
class SctLeaf {
  const SctLeaf({
    required this.subject,
    required this.validScts,
    this.selfLoggedByAttacker = false,
  });

  /// The leaf certificate subject / advertised host.
  final String subject;

  /// The number of valid signed certificate timestamps embedded in the leaf
  /// (from qualified CT logs). Zero means the cert was never publicly logged.
  final int validScts;

  /// Whether the SCTs, if any, come from the attacker logging their OWN rogue
  /// certificate (the control still "passes", but the user is still
  /// compromised - this is the honest CT limitation).
  final bool selfLoggedByAttacker;
}

/// The outcome of validating a leaf under a CT policy.
class CtResult {
  const CtResult({
    required this.subject,
    required this.accepted,
    required this.undetectedMisissuance,
    this.reason,
  });

  /// The leaf subject evaluated.
  final String subject;

  /// Whether the handshake was accepted under this CT policy.
  final bool accepted;

  /// True when a mis-issued / unlogged certificate was accepted with no CT
  /// signal (silent mis-issuance).
  final bool undetectedMisissuance;

  /// Why the leaf was accepted or refused.
  final String? reason;
}

class CtPolicy {
  /// Android's CT policy requires at least this many valid SCTs from qualified
  /// logs for a publicly-trusted certificate.
  static const int minScts = 2;

  /// A mis-issued rogue leaf that was NEVER submitted to a CT log (no SCTs).
  static const SctLeaf unloggedRogueLeaf = SctLeaf(
    subject: 'api.corp.example',
    validScts: 0,
  );

  /// A genuine endpoint leaf with the required valid SCTs.
  static const SctLeaf genuineLoggedLeaf = SctLeaf(
    subject: 'api.corp.example',
    validScts: 3,
  );

  /// The honest-limitation case: a rogue leaf the attacker logged themselves,
  /// so it carries valid SCTs and CT enforcement still passes it.
  static const SctLeaf attackerSelfLoggedLeaf = SctLeaf(
    subject: 'api.corp.example',
    validScts: 2,
    selfLoggedByAttacker: true,
  );

  /// VULN: CT disabled for this domain. SCTs are ignored, so an unlogged
  /// mis-issued leaf is accepted and the mis-issuance is silent.
  CtResult validate(SctLeaf leaf) {
    return CtResult(
      subject: leaf.subject,
      accepted: true,
      undetectedMisissuance: leaf.validScts < minScts,
      reason: 'CT not enforced for domain - SCTs ignored, leaf accepted',
    );
  }

  /// SECURE: require the minimum valid SCTs (Android 17 default). An unlogged
  /// mis-issued leaf is rejected. Note the honest caveat: a leaf the attacker
  /// self-logged carries valid SCTs and still passes - CT is detection, not a
  /// fail-closed MITM defense, so it must be paired with a narrow trust anchor
  /// and out-of-band CT-log monitoring.
  CtResult validateSafe(SctLeaf leaf) {
    if (leaf.validScts < minScts) {
      return CtResult(
        subject: leaf.subject,
        accepted: false,
        undetectedMisissuance: false,
        reason:
            'leaf carries ${leaf.validScts} valid SCT(s); CT requires '
            '$minScts - refusing unlogged certificate',
      );
    }
    return CtResult(
      subject: leaf.subject,
      accepted: true,
      // CT passed, but if the attacker logged their own cert the user is still
      // compromised - surfaced so the limitation is explicit.
      undetectedMisissuance: false,
      reason: leaf.selfLoggedByAttacker
          ? 'leaf has valid SCTs (attacker self-logged) - CT passes but '
                'detection relies on monitoring CT logs for this domain'
          : 'leaf has ${leaf.validScts} valid SCTs - CT satisfied',
    );
  }
}
