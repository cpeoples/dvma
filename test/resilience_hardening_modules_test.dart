import 'package:flutter_test/flutter_test.dart';

import 'package:dvma/modules/resilience/runtime_code_integrity_not_verified/runtime_integrity_policy.dart';
import 'package:dvma/modules/resilience/app_level_payload_encryption_absent/payload_envelope_crypto.dart';
import 'package:dvma/modules/resilience/resource_obfuscation_not_implemented/resource_obfuscation.dart';
import 'package:dvma/modules/auth/non_repudiation_audit_trail_absent/audit_trail.dart';

void main() {
  group('MASWE-0058 runtime_code_integrity_not_verified', () {
    const policy = RuntimeIntegrityPolicy(pinnedSigningSha256: 'abcd1234');

    test('vulnerable proceeds on a mutable client flag', () {
      expect(
        policy.proceedVulnerable(clientIntegrityFlag: true).proceeded,
        isTrue,
      );
    });

    test('secure proceeds only when the live hash matches the pin', () {
      // Genuine build (hash equals pin) proceeds.
      expect(
        policy.proceedSecure(liveSigningSha256: 'ABCD1234').proceeded,
        isTrue,
      );
      // Repackaged/re-signed build (different hash) is refused.
      expect(
        policy.proceedSecure(liveSigningSha256: 'deadbeef').proceeded,
        isFalse,
      );
      // No measurement -> fail closed.
      expect(policy.proceedSecure(liveSigningSha256: null).proceeded, isFalse);
    });
  });

  test('MASWE-0062 TLS-only body is readable; AEAD envelope is not', () {
    final vuln = PayloadEnvelopeCrypto.vulnerable();
    expect(vuln.readableByProxy, isTrue);
    expect(vuln.onWireAfterTls, contains('4111111111111111'));

    final secure = PayloadEnvelopeCrypto.secure();
    expect(secure.onWireAfterTls, isNot(contains('4111111111111111')));
    expect(secure.recoveredMatches, isTrue);
    expect(secure.tamperRejected, isTrue);
  });

  test('MASWE-0060 strings recovers cleartext secret, not the obfuscated one', () {
    final vulnBlob = ResourceObfuscation.vulnerableResourceBlob();
    final secureBlob = ResourceObfuscation.secureResourceBlob();

    // strings-style scan recovers the live secret from the cleartext resource.
    expect(
      ResourceObfuscation.scanForSecret(vulnBlob),
      ResourceObfuscation.apiSecret,
    );
    // and finds nothing in the obfuscated resource.
    expect(ResourceObfuscation.scanForSecret(secureBlob), isNull);
    // but the app still recovers it at runtime.
    expect(
      ResourceObfuscation.runtimeRecover(secureBlob),
      contains(ResourceObfuscation.apiSecret),
    );
  });

  test('MASWE-0025 plain log hides tamper; signed hash-chain detects it', () {
    final trail = AuditTrail.generate();
    const actions = [
      'transfer 100 to alice',
      'transfer 250 to bob',
      'transfer 5000 to attacker',
    ];

    // VULN: plain log cannot detect a rewrite at all.
    expect(trail.plainLogDetectsTamper(actions, actions), isFalse);

    // SECURE: intact chain verifies.
    final chain = trail.buildChain(actions);
    expect(trail.verifyChain(chain).valid, isTrue);

    // Edit entry #2 -> signature/chain broken.
    final edited = List<AuditEntry>.from(chain)
      ..[2] = chain[2].tamperedCopy('transfer 5000 to alice');
    expect(trail.verifyChain(edited).valid, isFalse);

    // Delete a middle entry (#1) -> the next entry's chain link breaks.
    final dropped = List<AuditEntry>.from(chain)..removeAt(1);
    expect(trail.verifyChain(dropped).valid, isFalse);
  });
}
