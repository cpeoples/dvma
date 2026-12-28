/// Over-Broad / Cross-Signed Trust Anchor helper (the eMudhra lesson).
///
/// INTENTIONALLY VULNERABLE (CWE-295 / CWE-296): certificate pinning narrows
/// the trust store, but only as far as what you pin. If an app pins a BROAD set
/// of root CAs (the convenient choice, so endpoint leaf certificates can rotate
/// freely), a rogue leaf that chains back to ANY pinned root is accepted - even
/// a leaf issued under a compromised intermediate that a pinned root
/// cross-signed. Pinning is "on", yet the pin set itself is the flaw.
///
/// This models the eMudhra CA incident (NowSecure, 2026): in April 2025 eMudhra
/// issued eight intermediate certificates whose private keys were single-byte
/// integers (4, 56, 66, 115, 155, 156, 230, 237), derivable from the public
/// certificate. They were cross-signed by a major CA, so devices that never
/// trusted eMudhra trusted them anyway. The flaw went undiscovered for 18
/// months, during which CRL / OCSP / CT could not help (they act only after
/// discovery). Narrowing the trust anchor would have.
///
/// This is an offline + deterministic SIMULATION. A presented certificate
/// [CertChain] carries its leaf subject and the chain of CA names up to a root.
/// The vulnerable [validate] accepts the chain if its root is in a broad pinned
/// root set (and accepts a cross-signed path through a compromised root). The
/// secure [validateSafe] pins a single vetted leaf SPKI and refuses any chain
/// whose leaf SPKI is not the pinned one, regardless of which root it chains to.
library;

/// A certificate chain presented during a TLS handshake.
class CertChain {
  const CertChain({
    required this.leafSubject,
    required this.leafSpki,
    required this.chain,
    this.crossSignedThroughCompromisedCa = false,
  });

  /// The leaf (endpoint) certificate subject / advertised host.
  final String leafSubject;

  /// The leaf certificate's Subject Public Key Info SHA-256 pin
  /// (`sha256/...`). This is what honest leaf/SPKI pinning compares.
  final String leafSpki;

  /// Ordered CA names from the issuing intermediate up to the terminating root.
  /// The last element is the root the chain terminates at.
  final List<String> chain;

  /// Whether this chain reaches a pinned root only via a compromised
  /// intermediate that a pinned root cross-signed (the eMudhra path).
  final bool crossSignedThroughCompromisedCa;

  /// The root CA this chain terminates at.
  String get root => chain.isEmpty ? '' : chain.last;
}

/// The outcome of validating a presented chain against a trust policy.
class PinResult {
  const PinResult({
    required this.leafSubject,
    required this.accepted,
    required this.mitmPossible,
    this.reason,
  });

  /// The leaf subject that was evaluated.
  final String leafSubject;

  /// Whether the handshake was accepted under this policy.
  final bool accepted;

  /// True when a rogue / cross-signed leaf was accepted - traffic is now
  /// interceptable despite pinning being "on".
  final bool mitmPossible;

  /// Why the chain was accepted or refused.
  final String? reason;
}

class TrustAnchorPolicy {
  /// The app's one genuinely vetted endpoint leaf SPKI. Honest pinning compares
  /// exactly this.
  static const String vettedLeafSpki =
      'sha256/vetted-leaf-corp-example-AAAAAAAAAAAAAAAAAAAAAAA=';

  /// VULN: an over-broad pinned ROOT set. Convenient (leaf certs can rotate
  /// freely under any of these roots), but it means the trust boundary is as
  /// wide as every CA these roots can issue or cross-sign - including a
  /// compromised, cross-signed intermediate. This is the eMudhra blind spot.
  static const Set<String> pinnedBroadRootSet = {
    'BigGlobal Root CA',
    'Regional Root CA',
    // BigGlobal Root CA cross-signed the eMudhra intermediate, so anything
    // under it chains back to a pinned root.
  };

  /// The genuine corporate endpoint leaf, issued under the vetted chain.
  static const CertChain genuineLeaf = CertChain(
    leafSubject: 'api.corp.example',
    leafSpki: vettedLeafSpki,
    chain: ['Corp Issuing CA', 'BigGlobal Root CA'],
  );

  /// A rogue leaf for the same host, issued under a compromised intermediate
  /// (single-byte key) that the pinned BigGlobal root cross-signed. Its SPKI is
  /// the attacker's, but its chain terminates at a pinned root.
  static const CertChain crossSignedRogueLeaf = CertChain(
    leafSubject: 'api.corp.example',
    leafSpki: 'sha256/rogue-emudhra-single-byte-key-ZZZZZZZZZZZZZZZ=',
    chain: ['eMudhra Compromised Intermediate', 'BigGlobal Root CA'],
    crossSignedThroughCompromisedCa: true,
  );

  /// VULN: accept the chain if it terminates at a pinned ROOT. A cross-signed
  /// rogue leaf passes because its chain reaches a pinned root, so "pinning is
  /// on" yet the rogue leaf is trusted.
  PinResult validate(CertChain presented) {
    final chainsToPinnedRoot = pinnedBroadRootSet.contains(presented.root);
    if (!chainsToPinnedRoot) {
      return PinResult(
        leafSubject: presented.leafSubject,
        accepted: false,
        mitmPossible: false,
        reason: 'chain root "${presented.root}" not in pinned root set',
      );
    }
    final rogue =
        presented.crossSignedThroughCompromisedCa ||
        presented.leafSpki != vettedLeafSpki;
    return PinResult(
      leafSubject: presented.leafSubject,
      accepted: true,
      mitmPossible: rogue,
      reason:
          'chain terminates at pinned root "${presented.root}" - accepted '
          '(leaf SPKI not checked)',
    );
  }

  /// SECURE: pin the single vetted LEAF SPKI. The chain / root is irrelevant;
  /// only the exact vetted public key is accepted, so a cross-signed rogue leaf
  /// (different SPKI) is refused even though it chains to a pinned root.
  PinResult validateSafe(CertChain presented) {
    if (presented.leafSpki != vettedLeafSpki) {
      return PinResult(
        leafSubject: presented.leafSubject,
        accepted: false,
        mitmPossible: false,
        reason:
            'leaf SPKI "${presented.leafSpki}" does not match the pinned '
            'vetted leaf - refusing (cross-signed root is irrelevant)',
      );
    }
    return PinResult(
      leafSubject: presented.leafSubject,
      accepted: true,
      mitmPossible: false,
      reason: 'leaf SPKI matches the single pinned vetted anchor',
    );
  }
}
