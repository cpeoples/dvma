import 'package:flutter/material.dart';

import '../../../core/evidence_sink.dart';
import '../../../core/native/component_ipc_bridge.dart';
import '../../../core/theme/dvma_colors.dart';
import '../../../core/vuln_demo_scaffold.dart';
import 'nfc_tag_dispatch_handler.dart';

/// NFC Tag-Dispatch Forgery (TDFA) -> Tap-to-Pay Without a Tap. Android-only.
///
/// A local zero-permission app constructs a tag-dispatch delivery in software
/// and injects it into Android's post-discovery dispatch path, driving an
/// externally-startable RW handler into its password-free tap-to-pay flow with
/// no physical NFC interaction. Reproduces CVE-2026-0081 / USENIX Security '26
/// "'Tap' Without Tapping".
class NfcTagDispatchForgeryScreen extends StatefulWidget {
  const NfcTagDispatchForgeryScreen({super.key});

  static const String vulnId = 'nfc_tag_dispatch_forgery';

  @override
  State<NfcTagDispatchForgeryScreen> createState() =>
      _NfcTagDispatchForgeryScreenState();
}

class _NfcTagDispatchForgeryScreenState
    extends State<NfcTagDispatchForgeryScreen> {
  final _handler = NfcTagDispatchHandler();
  DispatchResult? _vuln;
  DispatchResult? _secure;
  String? _nativeEvidence;
  bool _busy = false;

  // The real, driveable invocation: a software-forged NFC tag-dispatch with NO
  // physical tap, delivered to the exported RW handler. This exact command
  // works on device against NfcRwHandlerActivity.
  static const String _realInvocation =
      'adb shell am start -n com.dvma/.NfcRwHandlerActivity \\\n'
      '  -a android.nfc.action.NDEF_DISCOVERED \\\n'
      '  --es order "PAY:4999:merchant-7" --ez password_free true';

  Future<void> _run() async {
    setState(() => _busy = true);
    // On Android, actually forge the REAL NFC tag-dispatch in-process: deliver
    // a genuine NDEF_DISCOVERED Intent to the exported RW handler with no tag
    // (the same path `adb am` hits). Read back what the real handler executed.
    final native = await ComponentIpcBridge.startNfcDispatch(
      order: 'PAY:4999:merchant-7',
    );
    if (native != null) {
      await DvmaEvidence.record(
        NfcTagDispatchForgeryScreen.vulnId,
        'tdfa-real-dispatch',
        'forged real NDEF_DISCOVERED dispatch to exported NfcRwHandlerActivity '
            '(no physical tap): $native',
      );
    }
    // The in-app model is the offline/iOS contrast and the secure comparison.
    const forged = DispatchOrigin.softwareForged;
    final vuln = await _handler.onTagDispatchInsecure(
      origin: forged,
      amountCents: 4999,
      passwordFree: true,
    );
    final secure = await _handler.onTagDispatchSecure(
      origin: forged,
      amountCents: 4999,
      passwordFree: true,
    );
    if (!mounted) return;
    setState(() {
      _busy = false;
      _nativeEvidence = native;
      _vuln = vuln;
      _secure = secure;
    });
  }

  @override
  Widget build(BuildContext context) {
    return VulnDemoScaffold(
      vulnId: NfcTagDispatchForgeryScreen.vulnId,
      title: 'NFC Tag-Dispatch Forgery -> Tap-to-Pay Without a Tap',
      difficulty: DvmaDifficulty.hard,
      explanation:
          'Tap-to-X apps treat an NFC tap as proof of user proximity and '
          'intent. On Android the OS reads the tag, then dispatches the data '
          'to a registered reader/writer (RW) handler, but the post-discovery '
          'dispatch does NOT bind the delivery to a real NFC interaction. A '
          'local zero-permission app can construct a tag-dispatch delivery in '
          'software and inject it into that dispatch path, driving an '
          'externally-startable RW handler into its privileged flow with no '
          'physical tap at all (the "semantic origin gap"). On a password-free '
          'tap-to-pay configuration this reaches payment completion under the '
          'per-transaction cap (CVE-2026-0081 / USENIX Security \'26 TDFA, '
          'confirmed on 498 real apps incl. Alipay. This is distinct from the '
          'QR/NFC planted-tag module: here there is NO tag and NO tap, only a '
          'forged delivery. The secure path binds the privileged flow to a '
          'verified physical tap (a reader-mode session the app owns), so a '
          'forged delivery is refused.',
      children: [
        if (_busy) const LinearProgressIndicator(),
        DemoActionButton(
          label: 'Forge tag-dispatch -> tap-to-pay (no physical tap)',
          onPressed: _busy ? () {} : _run,
        ),
        if (_nativeEvidence != null)
          EvidencePanel(
            label: 'REAL on-device: exported NFC RW handler effect',
            value: _nativeEvidence!,
          ),
        EvidencePanel(
          label: 'Real driveable dispatch (no tap)',
          value: _realInvocation,
        ),
        if (_vuln != null) ...[
          EvidencePanel(
            label: 'VULN entered payment flow?',
            value: _vuln!.entered ? 'YES' : 'no',
          ),
          EvidencePanel(
            label: 'VULN charge from forged delivery',
            value: _vuln!.chargeCents > 0
                ? '${_vuln!.chargeCents}c (no tap occurred)'
                : '(none)',
          ),
          EvidencePanel(label: 'VULN reason', value: _vuln!.reason),
        ],
        if (_secure != null) ...[
          EvidencePanel(
            label: 'SECURE entered payment flow?',
            value: _secure!.entered ? 'YES (unexpected!)' : 'no (refused)',
          ),
          EvidencePanel(label: 'SECURE reason', value: _secure!.reason),
        ],
      ],
    );
  }
}
