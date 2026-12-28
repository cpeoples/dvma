import 'package:flutter/material.dart';

import '../../../core/evidence_sink.dart';
import '../../../core/native/crypto_key_bridge.dart';
import '../../../core/theme/dvma_colors.dart';
import '../../../core/vuln_demo_scaffold.dart';
import 'key_access_policy.dart';

/// Cryptographic Key Access Not Restricted (MASWE-0016).
///
/// A key protecting sensitive operations is usable with no user-authentication
/// binding, so any in-app code path uses it freely. The secure path requires a
/// fresh auth token bound to the key.
class CryptoKeyAccessNotRestrictedScreen extends StatefulWidget {
  const CryptoKeyAccessNotRestrictedScreen({super.key});

  static const String vulnId = 'crypto_key_access_not_restricted';

  @override
  State<CryptoKeyAccessNotRestrictedScreen> createState() =>
      _CryptoKeyAccessNotRestrictedScreenState();
}

class _CryptoKeyAccessNotRestrictedScreenState
    extends State<CryptoKeyAccessNotRestrictedScreen> {
  String? _vulnResult;
  String? _secureResult;
  String? _nativeResult;

  Future<void> _runVulnerable() async {
    final policy = KeyAccessPolicy();
    final r = policy.useKeyVulnerable();
    final native = await CryptoKeyBridge.keyAccessRestriction();

    await DvmaEvidence.record(
      CryptoKeyAccessNotRestrictedScreen.vulnId,
      'key-access',
      'unboundKeyUsedWithoutAuth=${r.allowed} :: output=${r.output} :: '
          'native=${native ?? 'unavailable (off-device fallback)'}',
    );

    if (!mounted) return;
    setState(() {
      _vulnResult =
          'key used without any auth : ${r.allowed}\n'
          'protected output leaked   : ${r.output}\n'
          'reason                    : ${r.reason}';
      _nativeResult = native;
    });
  }

  void _runSecure() {
    final policy = KeyAccessPolicy();
    final now = DateTime.now().millisecondsSinceEpoch;

    final noAuth = policy.useKeySecure(null, nowMs: now);
    final expired = policy.useKeySecure(
      KeyAccessPolicy.expiredAuth(now),
      nowMs: now,
    );
    final fresh = policy.useKeySecure(
      KeyAccessPolicy.freshAuth(now),
      nowMs: now,
    );

    setState(() {
      _secureResult =
          'no auth    -> allowed=${noAuth.allowed} (${noAuth.reason})\n'
          'expired    -> allowed=${expired.allowed} (${expired.reason})\n'
          'fresh auth -> allowed=${fresh.allowed} (${fresh.reason})';
    });
  }

  @override
  Widget build(BuildContext context) {
    return VulnDemoScaffold(
      vulnId: CryptoKeyAccessNotRestrictedScreen.vulnId,
      title: 'Cryptographic Key Access Not Restricted',
      difficulty: DvmaDifficulty.medium,
      explanation:
          'A key that authorizes payments is created with no user-'
          'authentication binding, so any in-app code path (or an attacker who '
          'reached code execution) uses it the moment the device is unlocked - '
          'no biometric, no per-use authorization. The vulnerable path uses the '
          'key and leaks the protected operation with zero auth. The secure '
          'path requires a fresh authentication token bound to this exact key '
          '(the app-level equivalent of setUserAuthenticationRequired): no '
          'token and an expired token are refused; only a fresh, key-bound auth '
          'authorizes use. On the Pixel, the native panel arms a real '
          'AndroidKeyStore key with setUserAuthenticationRequired(true) and '
          'reports whether the restriction could be bound on this device.',
      children: [
        DemoActionButton(
          label: 'Vulnerable: unbound key, no auth',
          onPressed: _runVulnerable,
        ),
        if (_vulnResult != null)
          EvidencePanel(label: 'unrestricted key use', value: _vulnResult!),
        if (_nativeResult != null)
          EvidencePanel(
            label: 'real AndroidKeyStore auth-binding (native)',
            value: _nativeResult!,
          ),
        DemoActionButton(
          label: 'Secure: require fresh key-bound auth',
          onPressed: _runSecure,
        ),
        if (_secureResult != null)
          EvidencePanel(label: 'auth-gated key use', value: _secureResult!),
      ],
    );
  }
}
