import 'package:flutter/material.dart';

import '../../../core/evidence_sink.dart';
import '../../../core/theme/dvma_colors.dart';
import '../../../core/vuln_demo_scaffold.dart';
import 'trust_anchor_pinning.dart';

/// Over-Broad / Cross-Signed Trust Anchor (the eMudhra lesson).
///
/// The app DOES pin, but pins a broad set of root CAs instead of its one vetted
/// anchor, so a rogue leaf that chains back to any pinned root (via a
/// cross-signed, compromised intermediate) is accepted. Distinct from "no
/// pinning" and "accept-all": here the pin set itself is the flaw.
class OverbroadTrustAnchorPinningScreen extends StatefulWidget {
  const OverbroadTrustAnchorPinningScreen({super.key});

  static const String vulnId = 'overbroad_trust_anchor_pinning';

  @override
  State<OverbroadTrustAnchorPinningScreen> createState() =>
      _OverbroadTrustAnchorPinningScreenState();
}

class _OverbroadTrustAnchorPinningScreenState
    extends State<OverbroadTrustAnchorPinningScreen> {
  static const CertChain _rogue = TrustAnchorPolicy.crossSignedRogueLeaf;

  String? _vulnResult;
  String? _secureResult;

  String _render(CertChain c, PinResult r) {
    final b = StringBuffer();
    b.writeln('leaf subject       : ${c.leafSubject}');
    b.writeln('leaf SPKI pin      : ${c.leafSpki}');
    b.writeln('chain              : ${c.chain.join(' -> ')}');
    b.writeln('terminates at root : ${c.root}');
    b.writeln('cross-signed path  : ${c.crossSignedThroughCompromisedCa}');
    b.writeln('handshake accepted : ${r.accepted}');
    b.writeln('mitm possible      : ${r.mitmPossible}');
    b.writeln('reason             : ${r.reason}');
    return b.toString().trimRight();
  }

  Future<void> _run() async {
    final policy = TrustAnchorPolicy();

    // VULN: a broad pinned-root set accepts the cross-signed rogue leaf because
    // its chain terminates at a pinned root (leaf SPKI never checked).
    final vuln = policy.validate(_rogue);

    // SECURE: a single pinned vetted leaf SPKI refuses the rogue leaf; the
    // cross-signed root is irrelevant.
    final secure = policy.validateSafe(_rogue);

    await DvmaEvidence.record(
      OverbroadTrustAnchorPinningScreen.vulnId,
      'trust-anchor-pinning',
      'pinnedRootSet=${TrustAnchorPolicy.pinnedBroadRootSet.toList()} :: '
          'rogueLeafAccepted=${vuln.accepted} :: '
          'mitmPossible=${vuln.mitmPossible} :: '
          'secureRefused=${!secure.accepted} :: '
          'secureReason=${secure.reason}',
    );

    if (!mounted) return;
    setState(() {
      _vulnResult = _render(_rogue, vuln);
      _secureResult = _render(_rogue, secure);
    });
  }

  @override
  Widget build(BuildContext context) {
    return VulnDemoScaffold(
      vulnId: OverbroadTrustAnchorPinningScreen.vulnId,
      title: 'Over-Broad / Cross-Signed Trust Anchor',
      difficulty: DvmaDifficulty.hard,
      explanation:
          'Pinning narrows the trust store, but only as far as what you pin. '
          'This build pins a broad set of root CAs so endpoint certificates can '
          'rotate freely, and one of those roots cross-signed a compromised '
          'intermediate. A rogue leaf issued under that intermediate still '
          'chains back to a pinned root, so the handshake is accepted and the '
          'traffic is interceptable even though pinning is "on". This is the '
          'eMudhra CA incident class: eight intermediates with single-byte '
          'private keys, cross-signed by a major CA, trusted for 18 months '
          'before discovery - where CRL/OCSP/CT all act only after discovery. '
          'The secure path pins a single vetted leaf SPKI and refuses any chain '
          'outside it, so the cross-signed rogue leaf is rejected. Narrowing '
          'the trust anchor, not revocation, protects the app in the window '
          'before discovery.',
      children: [
        DemoActionButton(
          label: 'Present cross-signed rogue leaf',
          onPressed: _run,
        ),
        if (_vulnResult != null)
          EvidencePanel(
            label: 'broad pinned-root set -> rogue leaf ACCEPTED (MITM)',
            value: _vulnResult!,
          ),
        if (_secureResult != null)
          EvidencePanel(
            label: 'single pinned leaf SPKI -> rogue leaf REFUSED',
            value: _secureResult!,
          ),
      ],
    );
  }
}
