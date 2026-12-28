import 'package:flutter/material.dart';

import '../../../core/evidence_sink.dart';
import '../../../core/theme/dvma_colors.dart';
import '../../../core/vuln_demo_scaffold.dart';
import 'signature_generator.dart';

/// Improper Signature Generation (ECDSA nonce reuse -> private-key recovery).
///
/// Real P-256 ECDSA break: two signatures that reuse the per-signature nonce
/// leak the long-term private key, which the attacker then uses to forge a
/// signature a real verifier accepts. The secure path uses a fresh CSPRNG
/// nonce per signature.
class ImproperSignatureGenerationScreen extends StatefulWidget {
  const ImproperSignatureGenerationScreen({super.key});

  static const String vulnId = 'improper_signature_generation';

  @override
  State<ImproperSignatureGenerationScreen> createState() =>
      _ImproperSignatureGenerationScreenState();
}

class _ImproperSignatureGenerationScreenState
    extends State<ImproperSignatureGenerationScreen> {
  String? _vulnResult;
  String? _secureResult;

  static String _hex(BigInt v) {
    var s = v.toRadixString(16);
    if (s.length.isOdd) s = '0$s';
    return s;
  }

  static String _short(BigInt v) {
    final h = _hex(v);
    return h.length <= 20
        ? h
        : '${h.substring(0, 10)}...${h.substring(h.length - 10)}';
  }

  Future<void> _runVulnerable() async {
    final g = SignatureGenerator.generate();
    const m1 = 'transfer 10 to alice';
    const m2 = 'transfer 10 to bob';
    const evil = 'transfer 1000000 to attacker';

    // VULN: two real signatures reusing the same nonce (identical r).
    final reused = g.signReusedNonce(m1, m2);
    // ATTACK: recover d from public info + the two signatures.
    final d = g.recoverKey(
      sig1: reused.sig1,
      sig2: reused.sig2,
      m1: m1,
      m2: m2,
    );
    final exact = d == g.trueKeyForProof;
    // FORGE: sign an attacker-chosen message and have the real verifier check.
    final forged = g.forge(evil, d);
    final accepted = g.verify(evil, forged);

    final b = StringBuffer();
    b.writeln('sig1.r : ${_short(reused.sig1.r)}');
    b.writeln('sig2.r : ${_short(reused.sig2.r)}  <- identical (nonce reused)');
    b.writeln('recovered d == real d : $exact');
    b.writeln('recovered d : ${_short(d)}');
    b.writeln('forged "$evil"');
    b.writeln('real ECDSA verifier accepts forgery : $accepted');

    await DvmaEvidence.record(
      ImproperSignatureGenerationScreen.vulnId,
      'ecdsa-nonce-reuse',
      'nonceReused(r1==r2)=${reused.sig1.r == reused.sig2.r} :: '
          'privateKeyRecoveredExactly=$exact :: '
          'forgedSignatureAcceptedByRealVerifier=$accepted :: '
          'recoveredD=${_hex(d)}',
    );

    if (!mounted) return;
    setState(() => _vulnResult = b.toString().trimRight());
  }

  Future<void> _runSecure() async {
    final g = SignatureGenerator.generate();
    const m1 = 'transfer 10 to alice';
    const m2 = 'transfer 10 to bob';
    final secure = g.signSecure(m1, m2);
    final distinct = secure.sig1.r != secure.sig2.r;

    // Prove recovery is impossible: attempting it does not yield the real key.
    final wrong = () {
      try {
        final d = g.recoverKey(
          sig1: secure.sig1,
          sig2: secure.sig2,
          m1: m1,
          m2: m2,
        );
        return d != g.trueKeyForProof;
      } catch (_) {
        return true;
      }
    }();

    final b = StringBuffer();
    b.writeln('sig1.r : ${_short(secure.sig1.r)}');
    b.writeln('sig2.r : ${_short(secure.sig2.r)}  <- distinct (fresh nonce)');
    b.writeln('distinct r (no reuse) : $distinct');
    b.writeln('key recovery fails    : $wrong');

    if (!mounted) return;
    setState(() => _secureResult = b.toString().trimRight());
  }

  @override
  Widget build(BuildContext context) {
    return VulnDemoScaffold(
      vulnId: ImproperSignatureGenerationScreen.vulnId,
      title: 'Improper Signature Generation (ECDSA nonce reuse)',
      difficulty: DvmaDifficulty.hard,
      explanation:
          'ECDSA security depends on the per-signature nonce k being unique and '
          'secret. This build signs with a faulty nonce source that reuses the '
          'same k for two different messages, so both real signatures share the '
          'same r. From that an attacker recovers k = (z1-z2)/(s1-s2) and then '
          'the long-term private key d = (s1*k-z1)/r (mod n), using only public '
          'information. This is genuine P-256 arithmetic (pointycastle): the '
          'vulnerable path recovers d (and proves recovered d equals the real '
          'd), then forges a signature on an attacker-chosen message that a '
          "real ECDSA verifier accepts under the victim's public key. The "
          'secure path draws a fresh CSPRNG nonce per signature, so the two r '
          'values differ and no key can be recovered.',
      children: [
        DemoActionButton(
          label: 'Vulnerable: reuse nonce -> recover key -> forge',
          onPressed: _runVulnerable,
        ),
        if (_vulnResult != null)
          EvidencePanel(
            label: 'real key recovery + forgery',
            value: _vulnResult!,
          ),
        DemoActionButton(
          label: 'Secure: fresh CSPRNG nonce per signature',
          onPressed: _runSecure,
        ),
        if (_secureResult != null)
          EvidencePanel(
            label: 'distinct nonces -> no recovery',
            value: _secureResult!,
          ),
      ],
    );
  }
}
