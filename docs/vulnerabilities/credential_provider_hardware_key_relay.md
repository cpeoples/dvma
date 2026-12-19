# Credential Provider Hardware-Key Relay -> assetlinks Origin-Binding Bypass

<!-- dvma:generated-stub -->
> **Training only.** This is an intentional vulnerability. See the root README disclaimer.

| Field | Value |
|-------|-------|
| ID | `credential_provider_hardware_key_relay` |
| Category | `auth` |
| Difficulty | hard |
| OWASP Mobile Top 10 (2024) | M3 |
| MASVS | MASVS-AUTH-2, MASVS-AUTH-3 |
| MASWE | MASWE-0020 |
| CWE | CWE-290, CWE-346, CWE-863 |
| Suggested tools | frida |

## Description

A calling app drives the NFC/USB hardware passkey directly, behind the credential provider, and obtains a WebAuthn assertion for a website that never authorized it in assetlinks.json - defeating the Credential Manager origin binding (over NFC this carries User Verification automatically) (Android credential-provider hardware-key bypass, s1m.fr Sept 2026; acknowledged by Google/GrapheneOS).

## Reproduce in the app

DVMA is the harness: open **Credential Provider Hardware-Key Relay -> assetlinks Origin-Binding Bypass** (`credential_provider_hardware_key_relay`) from the home index, tap the demo action, and read the on-screen evidence panel, which prints the concrete proof (leaked value, accepted replay, executed payload, or unauthorized result). Where a module provides a secure/hardened action, run it too and confirm the same attack is rejected. The published docs site renders a full step-by-step playbook for this module from the registry, including the optional on-device tooling path below.

## Expected tooling

- frida

## Standards mapping

- OWASP Mobile Top 10 (2024): M3
- OWASP MASVS: MASVS-AUTH-2, MASVS-AUTH-3
- OWASP MASWE: MASWE-0020
- CWE: CWE-290, CWE-346, CWE-863

## Real-platform leg (no theater)

This module ships a genuine end-to-end path, not only an in-app model:

- `CredentialRelayActivity` (`android/app/src/main/kotlin/com/dvma/`) is a real
  exported `Activity`. Because it is an Activity (not the application
  `Context`), the Jetpack `androidx.credentials.CredentialManager` can attach
  the **real system credential-provider UI** to a real window, so the
  `CreatePublicKeyCredential` + `GetPublicKeyCredential` calls are a true
  on-device round-trip against the provider.
- The RP id defaults to `webauthn.io`, a **real public relying party we do not
  control**, chosen because its real `https://webauthn.io/.well-known/assetlinks.json`
  genuinely does **not** list `com.dvma`. Anyone can fetch that file and confirm
  the package is absent, so the origin boundary is externally verifiable without
  us hosting anything.
- The artifact records the provider's **actual** outcome (success type, or the
  concrete `CreateCredentialException` / `GetCredentialException` subtype). On a
  correct/patched provider the unlisted caller is **refused**; that refusal,
  observed on a real round-trip, is the honest control. A leak (assertion
  returned to the unlisted caller) is the positive finding.

### Honest residual manual steps

Completing a passkey requires **user presence** (device unlock / biometric) and,
for the hardware-key variant, a **physical key tap over NFC/USB**. These are
legitimate OS user-presence gates; a lab cannot and should not auto-provision
them. The app observes the provider's decision around them; it does not fake a
signed assertion.

### Drive it from the shell

```sh
adb shell am start -n com.dvma/.CredentialRelayActivity \
  -a com.dvma.action.CREDENTIAL_RELAY \
  --es rp_id webauthn.io --es calling_package com.attacker.credpoc
# read the observed provider decision:
adb shell run-as com.dvma cat files/dvma-artifacts/credential_provider_hardware_key_relay.txt
```

### Automated verification

```sh
DVMA_LAB_PIN=1234 ONLY=credential_provider_hardware_key_relay \
  automation/scripts/verify_all_modules.sh
```

With `DVMA_LAB_PIN` set, the verifier launches the real Activity cross-process,
drives the provider sheet, and supplies genuine user presence. It owns the lock
lifecycle: it sets the throwaway PIN before the round-trip and clears it
afterward (including on interrupt), so no screen lock is left on the device.
Without `DVMA_LAB_PIN`, the lock is untouched and the presence gate is left for
a human. `required` user verification needs a lock; `preferred` (see below)
does not.

## Using your own TLS domain (prove the *positive* path)

The default `webauthn.io` setup demonstrates the **refusal / boundary** case
(unlisted caller). To demonstrate the **authorized** case (create+get
*succeeds*), and then relay it from an unlisted second package, point the RP
id at a registrable domain **you control**.

Android enforces this at the OS level; the app cannot shortcut any of it:

1. **Serve HTTPS with a valid CA-signed certificate** on your domain. The
   provider (via Google Play services) fetches
   `https://<your-domain>/.well-known/assetlinks.json` itself. A self-signed
   cert or a loopback/`127.0.0.1` address will **not** satisfy the passkey
   fetch (this is stricter than plain App Links), so a real public TLS endpoint
   is required.
2. **Publish an `assetlinks.json`** that lists your app package and its signing
   certificate SHA-256, delegating the WebAuthn / login-credential handling:

   ```json
   [
     {
       "relation": [
         "delegate_permission/common.handle_all_urls",
         "delegate_permission/common.get_login_creds"
       ],
       "target": {
         "namespace": "android_app",
         "package_name": "com.dvma",
         "sha256_cert_fingerprints": [
           "AB:CD:EF:...:12:34"
         ]
       }
     }
   ]
   ```

   Get the signing-cert SHA-256 for the build you installed:

   ```sh
   # debug key:
   keytool -list -v -keystore ~/.android/debug.keystore \
     -alias androiddebugkey -storepass android -keypass android \
     | grep -i 'SHA256:'
   # a release key:
   keytool -list -v -keystore android/app/<your-release>.jks \
     -alias <your-alias> | grep -i 'SHA256:'
   # or straight from the built APK:
   apksigner verify --print-certs build/app/outputs/flutter-apk/app-release.apk \
     | grep -i 'SHA-256'
   ```

   Colon-format the hex to match the `sha256_cert_fingerprints` entry.
3. **Point the module at your domain.** Either type it into the **RP domain**
   field on the module screen, or drive it from the shell:

   ```sh
   adb shell am start -n com.dvma/.CredentialRelayActivity \
     -a com.dvma.action.CREDENTIAL_RELAY \
     --es rp_id your-domain.example --es calling_package com.dvma
   ```

   With your `assetlinks.json` listing `com.dvma`, create+get **succeeds**
   (subject to device unlock / key tap). Re-run with
   `--es calling_package com.attacker.credpoc` (a package your file does **not**
   list) to exercise the origin boundary (and, on a vulnerable provider, the
   relay bypass).

## Setting your own defaults at build time

So you don't retype values (and so adb/CI runs pick them up), the defaults are
configurable without editing code:

- **Flutter / in-app screen defaults** via `--dart-define`:

  ```sh
  flutter build apk --release \
    --dart-define=DVMA_CRED_RP_ID=your-domain.example \
    --dart-define=DVMA_CRED_CALLER=com.dvma
  ```

  The RP domain / calling package fields on the screen pre-fill with these.

- **Native Activity defaults** (the bare-`adb am start` / CI path) via Gradle
  project properties:

  ```sh
  flutter build apk --release \
    -PdvmaCredRpId=your-domain.example -PdvmaCredCaller=com.dvma
  ```

  These seed `CredentialRelayActivity.DEFAULT_RP_ID` / `DEFAULT_CALLER`
  (exposed through `BuildConfig.CRED_RP_ID` / `CRED_CALLER`) and are used only
  when the Activity is launched without `rp_id` / `calling_package` extras.
