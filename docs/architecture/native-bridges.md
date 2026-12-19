The Flutter and Kotlin halves ship in the **same APK** and communicate over
Flutter [`MethodChannel`](https://docs.flutter.dev/platform-integration/platform-channels)s.
Every native cluster follows the same symmetric pattern.

## 1. Registration

`MainActivity.configureFlutterEngine` registers each native bridge on the shared
`FlutterEngine`:

- `BroadcastIpc`, the broadcast-IPC modules (`dvma/broadcast_ipc`)
- `ComponentIpc`, exported Activity / Service modules (`dvma/component_ipc`)
- `ProviderIpc`, ContentProvider modules (`dvma/provider_ipc`)
- `PlatformIpc`, PendingIntent / notification / overlay / widget / dynamic-code / accessibility (`dvma/platform_ipc`)
- `ResilienceProbe`, root/tamper/debugger probes (`dvma/resilience`)
- `SystemProviderProbe`, enablable system-provider surfaces, incl. the real IME (`dvma/system_provider`)
- an OTP broadcast channel (`dvma/otp_broadcast`) used by the cross-app OTP leak

## 2. A typed Dart bridge per channel

e.g. `PlatformIpcBridge` (`lib/core/native/platform_ipc_bridge.dart`) is the
client for `PlatformIpc.kt`. A module screen calls something like
`PlatformIpcBridge.postMutablePendingIntent()`.

## 3. The native op performs a real Android operation

It does not fake the effect, it posts an actual `Notification` carrying a
`FLAG_MUTABLE` + implicit `PendingIntent`, runs a real `DexClassLoader` over an
app-writable file, reads `Settings.canDrawOverlays`, sends a real broadcast, and
so on. Each of these is observable off-device (e.g.
`adb shell dumpsys notification`, or logcat under the `DVMA-EVIDENCE` tag).

## 4. Read-back via the native `EvidenceStore`

The native side records the effect into `EvidenceStore`, keyed by the module's
vuln id, and Dart reads it back with `applied(<id>)`. That recorded string is
what renders in the on-device **evidence panel**, so a populated panel is
on-device proof the vulnerable code path actually ran.

## 5. Graceful fallback off-Android

Every bridge is Android-only (`isAvailable => Platform.isAndroid`). On
iOS/desktop and under `flutter test`, calls return `null` and the screen falls
back to its in-memory model, so the demos and the test suite still work without
a device.

```text
   [Flutter module screen]  (lib/, Dart)
            │  MethodChannel call (e.g. postMutablePendingIntent)
            ▼
   [Native bridge]  PlatformIpc / BroadcastIpc / ComponentIpc / ProviderIpc / …  (Kotlin, same com.dvma APK)
            │  performs a real Android op (Notification, PendingIntent, DexClassLoader, broadcast, provider, …)
            │  → records into EvidenceStore  +  logs under the DVMA-EVIDENCE tag
            │
            ├──────────────► crosses the process boundary ─────────► [com.dvma.attacker]
            │                (implicit broadcast / exported component)   harvests → DVMA-ATTACKER log + capture file
            ▼
   Dart reads it back via applied(<id>) → renders the on-device Evidence Panel
            │
            ▼
   verify_all_modules.sh asserts the evidence panel is present  (on-device proof)
```

## Post-quantum crypto bridge (`dvma/pqc`): cross-platform, real primitives

The `quantum` category needs genuine NIST PQC primitives that DVMA's Dart
dependencies do not provide. Unlike the Android-only IPC bridges above, the
`dvma/pqc` channel is implemented on **both** platforms with real native code,
and the classical (vulnerable) paths run real crypto in Dart (PointyCastle
P-256 ECDH, RSA-2048/SHA-256, AES-256-GCM).

### Providers

Two independent real providers answer the same channel, so a module can show
"portable PQC" vs "OS-native PQC":

| Provider | Methods | Availability | Where |
| --- | --- | --- | --- |
| **liboqs** (Open Quantum Safe) | `mlKemExchange`, `mlDsaSignVerify` | Android (all), iOS 15+ | Vendored `liboqs` pinned to v0.16.0, minimal build (`KEM_ml_kem_768;SIG_ml_dsa_65`) |
| **Apple CryptoKit** | `mlKemExchangeCryptoKit`, `mlDsaSignVerifyCryptoKit` | iOS 26+ / macOS 26+ only | `MLKEM768` / `MLDSA65` in the system framework |

CryptoKit on iOS < 26 returns an `error` map explaining the OS floor rather than
faking a result, so the liboqs path is the proof on older OSes.

### Native wiring

- **Android**: JNI shim `android/app/src/main/cpp/dvma_pqc_bridge.c` over the
  `liboqs` CMake subproject, linked into `libdvma_native.so`; Kotlin
  `PqcBridge.kt` dispatches crypto to a worker thread and posts results back.
- **iOS**: liboqs is built from the same vendored submodule into
  `ios/third_party/liboqs.xcframework` by `ios/scripts/build_liboqs.sh` (device
  `ios-arm64` + fat simulator `ios-arm64_x86_64-simulator`, same minimal
  `KEM_ml_kem_768;SIG_ml_dsa_65` build as Android). The xcframework is generated,
  not committed (`.gitignore`d). A thin C shim `ios/Runner/dvma_pqc_bridge_ios.c`
  (exposed via the bridging header) wraps `OQS_KEM_*` / `OQS_SIG_*`;
  `DvmaNativeProbes.swift` implements the four `dvma/pqc` methods (liboqs +
  CryptoKit). `ios/scripts/wire_pqc.rb` builds the xcframework if missing, then
  adds the sources, links/embeds it, and sets the header search paths;
  `ios/scripts/clean_pqc_flags.rb` drops the manual `-loqs`/`LIBRARY_SEARCH_PATHS`
  so Xcode links the static-library xcframework natively.

### Durable PQC evidence

The secure PQC paths record into the same artifact sink as the classical paths
(`pqc-mlkem768`, `pqc-mldsa65`, `pqc-mlkem768-keywrap`,
`pqc-mlkem768-failclosed`, and the `-cryptokit` variants), so the proof survives
in the container artifact file, not only in os_log, which rotates. See [device access](/device-access/ios/) for pulling these off a device.
