/// NSSecureCoding-Off Deserialization Across a Shared App Group (iOS).
///
/// INTENTIONALLY VULNERABLE (CWE-502 deserialization of untrusted data): an app
/// reads an archived object from a shared App Group container using
/// NSKeyedUnarchiver with requiresSecureCoding = false (or
/// unarchiveObjectWithData:). Any other app in the same App Group writes a
/// crafted archive whose top-level object is an unexpected class, and the
/// reader instantiates it - a type-confusion / object-substitution attack that
/// can corrupt state or reach a dangerous class during decode.
///
/// Modeled faithfully: an archive declares its encoded class. [decodeVulnerable]
/// (requiresSecureCoding = false) instantiates whatever class the archive names.
/// [decodeSecure] (requiresSecureCoding = true, explicit allowed class)
/// refuses any archive whose top-level class is not the expected one.
library;

class Archive {
  const Archive({required this.declaredClass, required this.payload});

  /// The Objective-C class the archive claims to encode.
  final String declaredClass;

  /// Opaque archived payload.
  final String payload;
}

class DecodeResult {
  DecodeResult({
    required this.instantiatedClass,
    required this.substituted,
    required this.reason,
  });

  final String? instantiatedClass;

  /// True when a class other than the expected one was instantiated.
  final bool substituted;
  final String reason;
}

class AppGroupUnarchiver {
  AppGroupUnarchiver({required this.expectedClass});

  /// The class the reader actually expects (e.g. the app's settings model).
  final String expectedClass;

  /// VULN: requiresSecureCoding = false. Instantiate whatever class the archive
  /// names, including an attacker-chosen one written by another App Group app.
  DecodeResult decodeVulnerable(Archive a) {
    final substituted = a.declaredClass != expectedClass;
    return DecodeResult(
      instantiatedClass: a.declaredClass,
      substituted: substituted,
      reason: substituted
          ? 'instantiated attacker-substituted class ${a.declaredClass} '
                '(requiresSecureCoding=false)'
          : 'instantiated expected class',
    );
  }

  /// SECURE: requiresSecureCoding = true with an explicit allowed class. Any
  /// archive whose top-level class is not [expectedClass] is refused during
  /// decode.
  DecodeResult decodeSecure(Archive a) {
    if (a.declaredClass != expectedClass) {
      return DecodeResult(
        instantiatedClass: null,
        substituted: false,
        reason:
            'decode refused: archive class ${a.declaredClass} is not the '
            'allowed class $expectedClass (requiresSecureCoding=true)',
      );
    }
    return DecodeResult(
      instantiatedClass: a.declaredClass,
      substituted: false,
      reason: 'decoded allowed class under secure coding',
    );
  }
}
