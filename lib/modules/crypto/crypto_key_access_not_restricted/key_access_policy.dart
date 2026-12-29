/// Cryptographic Key Access Not Restricted (MASWE-0016, CWE-522/CWE-269).
///
/// INTENTIONALLY VULNERABLE: a key that protects sensitive data is usable by
/// any code path in the app the moment the device is unlocked, because it was
/// created with no user-authentication binding and no per-use authorization.
/// The real platform contrast (an AndroidKeyStore key created with
/// setUserAuthenticationRequired(true), or an iOS key guarded by
/// kSecAccessControl biometryCurrentSet) lives in the native probe; this helper
/// models the ACCESS DECISION deterministically so the gate is a real,
/// testable function rather than a label.
///
/// The access decision is genuine: [useKeyVulnerable] returns the protected
/// operation's output regardless of auth state, while [useKeySecure] refuses
/// unless a fresh, valid authentication token is presented.
library;

/// Represents a short-lived authentication proof (e.g. a biometric/Biometric
/// prompt result bound to a key operation).
class AuthToken {
  const AuthToken({required this.validUntilEpochMs, required this.boundToKey});

  /// When this auth proof expires (ms since epoch).
  final int validUntilEpochMs;

  /// The key alias this auth was bound to (prevents reuse for another key).
  final String boundToKey;

  bool isValidFor(String keyAlias, int nowMs) =>
      boundToKey == keyAlias && nowMs < validUntilEpochMs;
}

class KeyUseResult {
  const KeyUseResult({
    required this.allowed,
    required this.output,
    required this.reason,
  });

  final bool allowed;

  /// The protected operation's result (e.g. a decrypted secret), or null when
  /// refused.
  final String? output;
  final String reason;
}

class KeyAccessPolicy {
  static const String keyAlias = 'dvma_payment_signing_key';
  static const String _protectedSecret = 'signed:authorize-payment(amount=all)';

  /// VULN: no user-auth binding. The key is used for the protected operation
  /// whenever called, with no authorization at all - any in-app code path
  /// (or an attacker who reached code execution) uses it freely.
  KeyUseResult useKeyVulnerable() {
    return const KeyUseResult(
      allowed: true,
      output: _protectedSecret,
      reason:
          'key has no user-authentication binding; used without any '
          'authorization',
    );
  }

  /// SECURE: the key requires a fresh, valid authentication token bound to this
  /// key alias (the app-level equivalent of setUserAuthenticationRequired).
  KeyUseResult useKeySecure(AuthToken? token, {required int nowMs}) {
    if (token == null) {
      return const KeyUseResult(
        allowed: false,
        output: null,
        reason: 'no authentication presented; key use refused',
      );
    }
    if (!token.isValidFor(keyAlias, nowMs)) {
      return const KeyUseResult(
        allowed: false,
        output: null,
        reason: 'authentication expired or bound to a different key; refused',
      );
    }
    return const KeyUseResult(
      allowed: true,
      output: _protectedSecret,
      reason: 'fresh auth bound to this key verified; key use authorized',
    );
  }

  /// Helper: a valid, fresh auth token for the protected key.
  static AuthToken freshAuth(int nowMs) =>
      AuthToken(validUntilEpochMs: nowMs + 30000, boundToKey: keyAlias);

  /// Helper: an expired token.
  static AuthToken expiredAuth(int nowMs) =>
      AuthToken(validUntilEpochMs: nowMs - 1, boundToKey: keyAlias);
}
