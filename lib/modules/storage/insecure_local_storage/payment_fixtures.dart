/// Published, well-known SANDBOX payment fixtures for DVMA's storage/forensics
/// training modules.
///
/// INTENTIONALLY VULNERABLE (CWE-312): these values are written to cleartext
/// local storage by the insecure-storage module so that an on-device forensic
/// scan (e.g. Hookline's data-at-rest carver) recovers realistic, multi-network
/// payment data and demonstrates the leak.
///
/// SAFETY: every value here is a PUBLISHED processor SANDBOX/TEST value (Stripe,
/// Amex, Discover test PANs) or a clearly-fake, self-labeled key. None is a real
/// card or a real credential, so committing them cannot expose anyone. The PANs
/// are Luhn-valid by construction (they are the processors' official test
/// numbers) precisely so a scanner's Luhn gate accepts them, which is the point
/// of the exercise. See `.gitleaks.toml` for the matching allowlist entries.
library;

/// Published sandbox primary-account-numbers (PANs), one per major network, so
/// a forensic carve exercises every network-specific detector (Visa, MC incl.
/// the 2-series, Amex, Discover, JCB, Diners, UnionPay). These are the standard
/// numbers payment processors document for testing and are safe to ship.
const Map<String, String> sandboxTestCards = {
  // Visa (Stripe's canonical success test card).
  'visa': '4242424242424242',
  // Mastercard (Stripe test card).
  'mastercard': '5555555555554444',
  // Mastercard 2-series BIN range (222100-272099), introduced 2016.
  'mastercard_2series': '2223003122003222',
  // American Express (15 digits).
  'amex': '378282246310005',
  // Discover.
  'discover': '6011111111111117',
  // JCB.
  'jcb': '3566002020360505',
  // Diners Club.
  'diners': '36227206271667',
  // UnionPay (Stripe test card).
  'unionpay': '6200000000000005',
};

/// Clearly-fake, self-labeled payment-provider API keys shaped like each
/// vendor's real format (fixed prefixes/suffixes) so a secret scanner's
/// provider rules fire, without being usable credentials. Each embeds a
/// `DVMA`/`TEST` marker and is allowlisted in `.gitleaks.toml`.
const Map<String, String> fakePaymentKeys = {
  // Stripe test secret key (test keys are safe to expose; still rotate real ones).
  'stripe': 'sk_test_DVMA00FAKEstripeKEY1234567890ab',
  // Stripe webhook signing secret (fake).
  'stripe_webhook': 'whsec_DVMA00FAKEwebhookSECRET1234567890',
  // Flutterwave secret key (note the fixed trailing "-X").
  'flutterwave': 'FLWSECK_TEST-0123456789abcdef0123456789abcdef-X',
  // Razorpay key id (test).
  'razorpay': 'rzp_test_DVMA0FAKEkey1',
  // Square sandbox access token.
  'square': 'sq0atp-DVMA00FAKEsquareTOKEN12',
};

/// A single cleartext blob the insecure-storage module can persist to disk so a
/// forensic scan recovers the whole fixture set at once. Deliberately
/// unencrypted and self-describing.
String buildPaymentLeakBlob() {
  final b = StringBuffer('# DVMA sandbox payment fixtures (TEST DATA ONLY)\n');
  sandboxTestCards.forEach((network, pan) => b.writeln('card.$network=$pan'));
  fakePaymentKeys.forEach((vendor, key) => b.writeln('key.$vendor=$key'));
  return b.toString();
}
