import 'package:flutter/material.dart';

import '../../../core/evidence_sink.dart';
import '../../../core/theme/dvma_colors.dart';
import '../../../core/vuln_demo_scaffold.dart';
import 'audit_trail.dart';

/// Lack of Non-Repudiation for Critical Actions (MASWE-0025).
///
/// A plain mutable log lets an attacker edit/delete a record of a critical
/// action undetected. The secure path keeps a hash-chained, RSA-signed audit
/// trail where any tamper breaks verification.
class NonRepudiationAuditTrailAbsentScreen extends StatefulWidget {
  const NonRepudiationAuditTrailAbsentScreen({super.key});

  static const String vulnId = 'non_repudiation_audit_trail_absent';

  @override
  State<NonRepudiationAuditTrailAbsentScreen> createState() =>
      _NonRepudiationAuditTrailAbsentScreenState();
}

class _NonRepudiationAuditTrailAbsentScreenState
    extends State<NonRepudiationAuditTrailAbsentScreen> {
  String? _vulnResult;
  String? _secureResult;

  static const List<String> _actions = [
    'transfer 100 to alice',
    'transfer 250 to bob',
    'transfer 5000 to attacker',
  ];

  Future<void> _run() async {
    final trail = AuditTrail.generate();

    // VULN: plain log. Attacker rewrites the incriminating entry; nothing
    // detects it.
    final original = trail.plainLog(_actions);
    final tampered = List<String>.from(original)
      ..[2] = 'transfer 5000 to alice'; // cover their tracks
    final vulnDetects = trail.plainLogDetectsTamper(original, tampered);

    // SECURE: hash-chained signed trail. Same tamper breaks verification.
    final chain = trail.buildChain(_actions);
    final goodVerify = trail.verifyChain(chain);
    final tamperedChain = List<AuditEntry>.from(chain)
      ..[2] = chain[2].tamperedCopy('transfer 5000 to alice');
    final badVerify = trail.verifyChain(tamperedChain);
    // Deletion attack: drop a middle entry, breaking the next chain link.
    final droppedChain = List<AuditEntry>.from(chain)..removeAt(1);
    final dropVerify = trail.verifyChain(droppedChain);

    await DvmaEvidence.record(
      NonRepudiationAuditTrailAbsentScreen.vulnId,
      'non-repudiation',
      'plainLogDetectsTamper=$vulnDetects :: '
          'chainValidWhenIntact=${goodVerify.valid} :: '
          'chainDetectsEdit=${!badVerify.valid} (${badVerify.reason}) :: '
          'chainDetectsDeletion=${!dropVerify.valid} (${dropVerify.reason})',
    );

    if (!mounted) return;
    setState(() {
      _vulnResult =
          'attacker rewrote entry #2 to hide the theft\n'
          'plain log detects tamper : $vulnDetects\n'
          '(the action is now deniable / untraceable)';
      _secureResult =
          'intact chain verifies     : ${goodVerify.valid}\n'
          'edited entry detected      : ${!badVerify.valid} (${badVerify.reason})\n'
          'deleted entry detected     : ${!dropVerify.valid} (${dropVerify.reason})';
    });
  }

  @override
  Widget build(BuildContext context) {
    return VulnDemoScaffold(
      vulnId: NonRepudiationAuditTrailAbsentScreen.vulnId,
      title: 'Lack of Non-Repudiation for Critical Actions',
      difficulty: DvmaDifficulty.medium,
      explanation:
          'Critical actions (money transfers) are recorded in a plain, mutable '
          'log with no integrity protection, so an attacker who reaches the log '
          'edits or deletes an entry and the action becomes deniable and '
          'untraceable. Run the demo: the vulnerable plain log cannot detect '
          'the rewrite at all. The secure path keeps a hash-chained, RSA-signed '
          'audit trail - each entry embeds the previous entry hash and is '
          'signed with a real key - so editing entry #2 breaks its signature '
          'and chain link, and deleting it breaks the next link. Both tampers '
          'are genuinely detected, giving non-repudiation.',
      children: [
        DemoActionButton(label: 'Run audit-trail tamper test', onPressed: _run),
        if (_vulnResult != null)
          EvidencePanel(
            label: 'plain log (tamper undetected)',
            value: _vulnResult!,
          ),
        if (_secureResult != null)
          EvidencePanel(
            label: 'hash-chained signed trail (tamper detected)',
            value: _secureResult!,
          ),
      ],
    );
  }
}
