import 'package:flutter/material.dart';

import '../../../core/evidence_sink.dart';
import '../../../core/theme/dvma_colors.dart';
import '../../../core/vuln_demo_scaffold.dart';
import 'ct_policy.dart';

/// Certificate Transparency Not Enforced (Android 17 default-on class).
///
/// The app opts its endpoints out of Certificate Transparency, so a mis-issued
/// certificate that was never publicly logged is accepted with no signal. The
/// secure path requires valid SCTs. Honest caveat: CT is a detection control,
/// not a fail-closed MITM defense.
class CertificateTransparencyNotEnforcedScreen extends StatefulWidget {
  const CertificateTransparencyNotEnforcedScreen({super.key});

  static const String vulnId = 'certificate_transparency_not_enforced';

  @override
  State<CertificateTransparencyNotEnforcedScreen> createState() =>
      _CertificateTransparencyNotEnforcedScreenState();
}

class _CertificateTransparencyNotEnforcedScreenState
    extends State<CertificateTransparencyNotEnforcedScreen> {
  static const SctLeaf _unlogged = CtPolicy.unloggedRogueLeaf;
  static const SctLeaf _selfLogged = CtPolicy.attackerSelfLoggedLeaf;

  String? _vulnResult;
  String? _secureResult;
  String? _limitResult;

  String _render(SctLeaf leaf, CtResult r) {
    final b = StringBuffer();
    b.writeln('leaf subject         : ${leaf.subject}');
    b.writeln('valid SCTs           : ${leaf.validScts}');
    b.writeln('attacker self-logged : ${leaf.selfLoggedByAttacker}');
    b.writeln('handshake accepted   : ${r.accepted}');
    b.writeln('silent misissuance   : ${r.undetectedMisissuance}');
    b.writeln('reason               : ${r.reason}');
    return b.toString().trimRight();
  }

  Future<void> _run() async {
    final policy = CtPolicy();

    // VULN: CT disabled -> the unlogged rogue leaf is accepted with no signal.
    final vuln = policy.validate(_unlogged);

    // SECURE: CT enforced -> the unlogged rogue leaf is refused.
    final secure = policy.validateSafe(_unlogged);

    // HONEST LIMITATION: a leaf the attacker self-logged carries valid SCTs and
    // still passes CT enforcement, so detection needs CT-log monitoring.
    final limit = policy.validateSafe(_selfLogged);

    await DvmaEvidence.record(
      CertificateTransparencyNotEnforcedScreen.vulnId,
      'certificate-transparency',
      'ctDisabledAcceptedUnlogged=${vuln.accepted} :: '
          'silentMisissuance=${vuln.undetectedMisissuance} :: '
          'ctEnforcedRefusedUnlogged=${!secure.accepted} :: '
          'attackerSelfLoggedStillPasses=${limit.accepted}',
    );

    if (!mounted) return;
    setState(() {
      _vulnResult = _render(_unlogged, vuln);
      _secureResult = _render(_unlogged, secure);
      _limitResult = _render(_selfLogged, limit);
    });
  }

  @override
  Widget build(BuildContext context) {
    return VulnDemoScaffold(
      vulnId: CertificateTransparencyNotEnforcedScreen.vulnId,
      title: 'Certificate Transparency Not Enforced',
      difficulty: DvmaDifficulty.medium,
      explanation:
          'Certificate Transparency requires certificates to be published to '
          'public, append-only logs and clients to demand signed certificate '
          'timestamps (SCTs) proving publication. Android 17 enables CT '
          'enforcement by default for apps targeting API 36, so a mis-issued '
          'certificate that was never logged is rejected. This build opts its '
          'endpoints out of CT, so a leaf with no valid SCTs is accepted and an '
          'unlogged mis-issuance leaves no trace. The secure path requires '
          'valid SCTs and rejects a leaf that lacks them. The honest limitation '
          'below: CT is a detection control - an attacker who logs their OWN '
          'rogue certificate presents valid SCTs and still connects, so CT '
          'narrows the window but does not replace a narrow trust anchor.',
      children: [
        DemoActionButton(
          label: 'Present unlogged rogue leaf (no SCTs)',
          onPressed: _run,
        ),
        if (_vulnResult != null)
          EvidencePanel(
            label: 'CT disabled -> unlogged leaf ACCEPTED (silent misissuance)',
            value: _vulnResult!,
          ),
        if (_secureResult != null)
          EvidencePanel(
            label: 'CT enforced -> unlogged leaf REFUSED',
            value: _secureResult!,
          ),
        if (_limitResult != null)
          EvidencePanel(
            label: 'honest limit: attacker self-logged leaf still PASSES CT',
            value: _limitResult!,
          ),
      ],
    );
  }
}
