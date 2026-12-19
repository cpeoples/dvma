import '../../../core/config/dvma_env.dart';

/// Mutable runtime config for the assistant's model endpoint.
///
/// INTENTIONALLY VULNERABLE (CWE-349): [baseUrl] is a plain mutable global with
/// no allow-list and no provenance check, so any caller (including an untrusted
/// deep-link handler) can repoint the app's model channel at an arbitrary host.
/// A correct implementation would pin the endpoint to a vetted allow-list and
/// reject any value not on it.
class ModelEndpointConfig {
  ModelEndpointConfig._();

  /// The vetted default the app ships with (its real model endpoint).
  static String get vetted => DvmaEnv.llm.openRouter.endpoint;

  /// The live model base URL. VULN: writable by anyone, including untrusted
  /// input, with no validation.
  static String baseUrl = DvmaEnv.llm.openRouter.endpoint;

  /// Restore the vetted default (what an allow-list would have enforced).
  static void reset() => baseUrl = vetted;
}
