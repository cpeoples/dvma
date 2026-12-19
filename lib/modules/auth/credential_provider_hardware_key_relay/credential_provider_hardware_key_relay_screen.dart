import 'package:flutter/material.dart';

import '../../../core/native/component_ipc_bridge.dart';
import '../../../core/theme/dvma_colors.dart';
import '../../../core/vuln_demo_scaffold.dart';
import 'credential_provider_relay.dart';

/// Credential Provider Hardware-Key Relay -> assetlinks Origin-Binding Bypass.
/// Android-only.
///
/// A calling app drives the NFC/USB hardware passkey directly, behind the
/// credential provider, and obtains a WebAuthn assertion for a website that
/// never authorized it in assetlinks.json. Reproduces the Android credential
/// provider hardware-key bypass (s1m.fr, Sept 2026).
class CredentialProviderHardwareKeyRelayScreen extends StatefulWidget {
  const CredentialProviderHardwareKeyRelayScreen({super.key});

  static const String vulnId = 'credential_provider_hardware_key_relay';

  @override
  State<CredentialProviderHardwareKeyRelayScreen> createState() =>
      _CredentialProviderHardwareKeyRelayScreenState();
}

class _CredentialProviderHardwareKeyRelayScreenState
    extends State<CredentialProviderHardwareKeyRelayScreen> {
  // Build-time defaults. Override WITHOUT editing code via --dart-define:
  //   flutter build apk \
  //     --dart-define=DVMA_CRED_RP_ID=your-domain.example \
  //     --dart-define=DVMA_CRED_CALLER=com.dvma
  // (See docs/vulnerabilities/credential_provider_hardware_key_relay.md.)
  // webauthn.io is a REAL public RP whose real /.well-known/assetlinks.json
  // does NOT list com.dvma, so the origin boundary is externally verifiable
  // out of the box. Point rpId at your own TLS domain to prove the positive
  // (authorized -> create+get succeeds) case.
  static const _defaultRpId = String.fromEnvironment(
    'DVMA_CRED_RP_ID',
    defaultValue: 'webauthn.io',
  );
  static const _defaultCaller = String.fromEnvironment(
    'DVMA_CRED_CALLER',
    defaultValue: 'com.attacker.credpoc',
  );
  // userVerification level. 'required' (default) is most faithful: the relayed
  // assertion carries UV. Relax to 'preferred' only for a lock-less lab device
  // (--dart-define=DVMA_CRED_UV=preferred); the assertion then has uv=false.
  static const _uv = String.fromEnvironment(
    'DVMA_CRED_UV',
    defaultValue: 'required',
  );

  late final TextEditingController _rpIdCtl = TextEditingController(
    text: _defaultRpId,
  );
  late final TextEditingController _callerCtl = TextEditingController(
    text: _defaultCaller,
  );

  // The in-app assetlinks model mirrors the real association: only a
  // first-party package is listed, NOT the attacker's app.
  final _relay = CredentialProviderRelay(
    const AssetLinks({
      'webauthn.io': {'io.webauthn.official'},
    }),
  );
  AssertionResult? _vuln;
  AssertionResult? _secure;
  String? _realRoundTrip;
  bool _busy = false;

  String get _rpId =>
      _rpIdCtl.text.trim().isEmpty ? _defaultRpId : _rpIdCtl.text.trim();
  String get _attackerPkg =>
      _callerCtl.text.trim().isEmpty ? _defaultCaller : _callerCtl.text.trim();

  @override
  void dispose() {
    _rpIdCtl.dispose();
    _callerCtl.dispose();
    super.dispose();
  }

  Future<void> _run() async {
    setState(() => _busy = true);
    final vuln = await _relay.assertInsecure(
      rpId: _rpId,
      callingPackage: _attackerPkg,
      keyTapped: true,
    );
    final secure = await _relay.assertSecure(
      rpId: _rpId,
      callingPackage: _attackerPkg,
      keyTapped: true,
    );
    if (!mounted) return;
    setState(() {
      _busy = false;
      _vuln = vuln;
      _secure = secure;
    });
  }

  /// Real end-to-end: launch the native CredentialRelayActivity, which drives
  /// the Jetpack CredentialManager create+get round-trip from a real Activity
  /// context (so the system provider UI runs) and records the provider's actual
  /// origin-binding decision. May pause on real user presence (device unlock /
  /// key tap).
  Future<void> _runRealRoundTrip() async {
    setState(() => _busy = true);
    final outcome = await ComponentIpcBridge.startCredentialRelay(
      rpId: _rpId,
      callingPackage: _attackerPkg,
      uv: _uv,
    );
    if (!mounted) return;
    setState(() {
      _busy = false;
      _realRoundTrip =
          outcome ?? 'off-Android (native round-trip is Android-only)';
    });
  }

  @override
  Widget build(BuildContext context) {
    return VulnDemoScaffold(
      vulnId: CredentialProviderHardwareKeyRelayScreen.vulnId,
      title: 'Credential Provider Hardware-Key Relay',
      difficulty: DvmaDifficulty.hard,
      explanation:
          'Android protects hardware passkeys by (1) refusing to let a '
          'non-browser app ask the credential provider to log in to an '
          'ARBITRARY website: the site must list the app in its '
          'assetlinks.json, and (2) blocking a calling app from talking '
          'directly to the NFC/USB key while the provider is in the '
          'foreground. The bug: a calling app, even behind the provider, can '
          'drive the hardware key directly and get a WebAuthn assertion for a '
          'site that never authorized it, defeating the assetlinks origin '
          'binding (over NFC this even carries User Verification '
          'automatically). The vulnerable path issues the relayed assertion '
          'without re-binding it to the authorized (rpId, package) pair, so '
          'the attacker app logs in to webauthn.io though assetlinks lists '
          'only the first-party app. The secure path enforces the '
          'assetlinks-verified association, so an unlisted caller is refused '
          '(Android credential-provider hardware-key bypass, s1m.fr Sept '
          '2026).',
      children: [
        if (_busy) const LinearProgressIndicator(),
        TextField(
          controller: _rpIdCtl,
          enabled: !_busy,
          decoration: const InputDecoration(
            labelText: 'RP domain (rpId): your own TLS domain or webauthn.io',
            helperText:
                'Provider fetches https://<rpId>/.well-known/'
                'assetlinks.json over HTTPS (valid CA cert required).',
            helperMaxLines: 3,
          ),
        ),
        TextField(
          controller: _callerCtl,
          enabled: !_busy,
          decoration: const InputDecoration(
            labelText: 'Calling package',
            helperText:
                'The package requesting the credential. Absent from the '
                'RP assetlinks.json => origin boundary; listed => authorized.',
            helperMaxLines: 3,
          ),
        ),
        const SizedBox(height: 8),
        DemoActionButton(
          label: 'Relay to key behind provider -> assert for unlisted RP',
          onPressed: _busy ? () {} : _run,
        ),
        DemoActionButton(
          label:
              'REAL round-trip: drive CredentialManager (create+get) from '
              'an Activity',
          onPressed: _busy ? () {} : _runRealRoundTrip,
        ),
        if (_realRoundTrip != null)
          EvidencePanel(
            label: 'REAL on-device: provider create+get decision (observed)',
            value: _realRoundTrip!,
          ),
        if (_vuln != null) ...[
          EvidencePanel(
            label:
                'MODEL (illustration, not on-device proof): assertion '
                'issued for unlisted caller?',
            value: _vuln!.assertionIssued ? 'YES (${_vuln!.rpId})' : 'no',
          ),
          EvidencePanel(label: 'MODEL reason', value: _vuln!.reason),
        ],
        if (_secure != null) ...[
          EvidencePanel(
            label: 'MODEL (illustration): secure path assertion issued?',
            value: _secure!.assertionIssued
                ? 'YES (unexpected!)'
                : 'no (refused)',
          ),
          EvidencePanel(label: 'MODEL reason (secure)', value: _secure!.reason),
        ],
      ],
    );
  }
}
