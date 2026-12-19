import java.util.Properties

plugins {
    id("com.android.application")
    // The Flutter Gradle Plugin must be applied after the Android and Kotlin Gradle plugins.
    id("dev.flutter.flutter-gradle-plugin")
}

// Opt-in Espresso/UiAutomator instrumentation suite (automation/espresso/).
// Off by default so normal `flutter build`/`flutter run` never compile or ship
// the androidTest sources. Enable with `-PdvmaAndroidTest=true`, e.g.:
//   ./gradlew connectedDebugAndroidTest -PdvmaAndroidTest=true
val dvmaAndroidTest = (project.findProperty("dvmaAndroidTest") as String?) == "true"

// SINGLE SOURCE OF TRUTH for the app package. Read from config/app.json at the
// repo root so the id is authored in exactly one human-facing place. Gradle
// derives applicationId + namespace from it; BuildConfig.APPLICATION_ID and the
// manifest ${applicationId} placeholders then flow to all runtime code, and
// `dart run tool/sync_app_id.dart` propagates the same value to Dart flavors,
// iOS, and the companion attacker app.
val dvmaAppId: String = run {
    val appJson = rootProject.projectDir.parentFile.resolve("config/app.json")
    val text = appJson.readText()
    Regex("\"app_id\"\\s*:\\s*\"([^\"]+)\"").find(text)?.groupValues?.get(1)
        ?: error("config/app.json is missing an \"app_id\" entry")
}

// Optional release signing config, read from android/app/key.properties
// (gitignored; see android/key.properties.example). Absent on dev machines and
// PR CI, where the release build falls back to the debug key so
// `flutter run --release` still works. Present on tagged-release CI, which
// materializes key.properties from repo secrets before building. Loaded here so
// the buildTypes block below can pick it only when real credentials exist.
// storeFile inside it is resolved relative to this app/ dir (see the signing
// config below), so a bare filename sits beside key.properties.
val keyProps = Properties().apply {
    val f = rootProject.file("app/key.properties")
    if (f.exists()) f.inputStream().use { load(it) }
}
val hasReleaseSigning = keyProps.getProperty("storeFile") != null

android {
    namespace = dvmaAppId
    // Toolchain versions come from the repo-root catalog (gradle/libs.versions.toml).
    // compileSdk is pinned there (not inherited from flutter.compileSdkVersion)
    // because several AndroidX deps pulled in by our plugins require API 33+.
    compileSdk = libs.versions.compileSdk.get().toInt()
    ndkVersion = flutter.ndkVersion

    // Generate BuildConfig so runtime code can read BuildConfig.APPLICATION_ID
    // instead of hardcoding the package. The applicationId below derives from
    // config/app.json (the single source of truth); Kotlin derives the OTP
    // action/permission from it, the manifest uses ${applicationId}, and Dart
    // receives it via the DVMA_APP_ID --dart-define (synced from config/app.json).
    buildFeatures {
        buildConfig = true
    }

    compileOptions {
        val javaVersion = JavaVersion.toVersion(libs.versions.jvmTarget.get())
        sourceCompatibility = javaVersion
        targetCompatibility = javaVersion
    }

    // Real vulnerable NDK library for native_code_memory_bugs (src/main/cpp).
    // FOR AUTHORIZED SECURITY-TRAINING USE ONLY - compiles a genuine C stack
    // buffer overflow into libdvma_native.so for ghidra/gdb/frida analysis.
    externalNativeBuild {
        cmake {
            path = file("src/main/cpp/CMakeLists.txt")
        }
    }

    defaultConfig {
        // Derived from config/app.json - the single source of truth. Do not
        // hardcode; edit config/app.json and re-run tool/sync_app_id.dart.
        applicationId = dvmaAppId
        // You can update the following values to match your application needs.
        // For more information, see: https://flutter.dev/to/review-gradle-config.
        minSdk = flutter.minSdkVersion
        targetSdk = flutter.targetSdkVersion
        // Uses the version code from pubspec.yaml. When using split APKs, 1000 * ABI_VERSION
        // is added automatically by Flutter. (https://developer.android.com/studio/build/configure-apk-splits#configure-APK-versions)
        // You can force using the value of versionCode by specifying the `-P force-version-code-ignoring-abi=true`
        // flag during build.
        versionCode = flutter.versionCode
        versionName = flutter.versionName

        if (dvmaAndroidTest) {
            testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        }

        // credential_provider_hardware_key_relay build-time defaults for the
        // adb-direct / CI path (the in-app screen passes these explicitly, so
        // these only seed CredentialRelayActivity's own DEFAULT_* when launched
        // without extras). Override without editing code, e.g.:
        //   flutter build apk \
        //     -PdvmaCredRpId=your-domain.example -PdvmaCredCaller=com.dvma
        // webauthn.io is a real public RP whose real assetlinks.json does NOT
        // list this package, so the origin boundary is verifiable by default.
        val credRpId = (project.findProperty("dvmaCredRpId") as String?)
            ?: "webauthn.io"
        val credCaller = (project.findProperty("dvmaCredCaller") as String?)
            ?: "com.attacker.credpoc"
        // userVerification level for the WebAuthn request. Default "required"
        // is most faithful to the s1m.fr finding (the relayed assertion carries
        // UV). Relax to "preferred" ONLY for a lock-less lab/CI device so
        // create+get can still complete; the resulting assertion then has
        // uv=false, a weaker claim, documented in the module doc.
        val credUv = (project.findProperty("dvmaCredUv") as String?) ?: "required"
        buildConfigField("String", "CRED_RP_ID", "\"$credRpId\"")
        buildConfigField("String", "CRED_CALLER", "\"$credCaller\"")
        buildConfigField("String", "CRED_UV", "\"$credUv\"")
    }

    // Only feed the opt-in Espresso/UiAutomator sources to the compiler when
    // the suite is enabled; otherwise the androidTest dir is ignored entirely.
    sourceSets {
        getByName("androidTest") {
            kotlin.setSrcDirs(
                if (dvmaAndroidTest) {
                    listOf("src/androidTest/kotlin")
                } else {
                    emptyList()
                }
            )
        }
    }

    signingConfigs {
        // Only define the release signing config when real credentials exist
        // (android/key.properties present), so a missing file never fails
        // configuration on dev machines or PR CI - the release build just falls
        // back to the debug key there.
        if (hasReleaseSigning) {
            create("release") {
                storeFile = file(keyProps.getProperty("storeFile"))
                storePassword = keyProps.getProperty("storePassword")
                keyAlias = keyProps.getProperty("keyAlias")
                keyPassword = keyProps.getProperty("keyPassword")
            }
        }
    }

    buildTypes {
        release {
            // Use the real release key when key.properties is present (tagged-
            // release CI or a configured dev machine); otherwise fall back to the
            // debug key so `flutter run --release` still works locally/on PR CI.
            signingConfig = if (hasReleaseSigning) {
                signingConfigs.getByName("release")
            } else {
                signingConfigs.getByName("debug")
            }

            // INTENTIONALLY VULNERABLE (FOR AUTHORIZED SECURITY-TRAINING ONLY):
            // ship the release build unshrunk and unobfuscated so static
            // analysers see the real findings on the produced APK:
            //   * isMinifyEnabled=false  -> no_obfuscation (CWE-656, MASWE-0059)
            //   * proguard/R8 disabled   -> symbols/strings survive for jadx.
            // A hardened release would enable R8 + ProGuard. The debuggable
            // finding (CWE-489) is set via android:debuggable="true" in the
            // release source-set manifest (src/release/AndroidManifest.xml)
            // rather than buildType.isDebuggable, because the latter makes
            // Flutter compile Dart in debug/JIT mode and emit app-debug.apk,
            // breaking `flutter build apk --release`. Setting it in the manifest
            // keeps a genuine AOT release build whose APK still trips CWE-489.
            isMinifyEnabled = false
            isShrinkResources = false
        }
    }

    lint {
        // The release manifest intentionally hardcodes android:debuggable="true"
        // (CWE-489 training). lintVitalRelease treats HardcodedDebugMode as fatal
        // and would fail the release build, so disable just that one rule.
        disable += "HardcodedDebugMode"
    }
}

kotlin {
    compilerOptions {
        jvmTarget = org.jetbrains.kotlin.gradle.dsl.JvmTarget.fromTarget(
            libs.versions.jvmTarget.get(),
        )
    }
}

// Runtime dependencies for real-platform vulnerability modules.
// FOR AUTHORIZED SECURITY-TRAINING USE ONLY.
//   * androidx.credentials backs credential_provider_hardware_key_relay: the
//     module calls the REAL Jetpack CredentialManager API on-device (the
//     credential-provider surface whose origin binding is bypassed), rather
//     than only the framework service handle. Requires compileSdk 34+ (we are
//     on 36). credentials-play-services-auth supplies the FIDO2/passkey
//     provider so GetCredentialRequest with a PublicKeyCredential option is a
//     genuine request, not a stub.
dependencies {
    implementation("androidx.credentials:credentials:1.3.0")
    implementation("androidx.credentials:credentials-play-services-auth:1.3.0")
}

// Espresso/UiAutomator instrumentation deps - only pulled in when the opt-in
// suite is enabled (`-PdvmaAndroidTest=true`). See automation/README.md.
// Versions live in the repo-root catalog (gradle/libs.versions.toml), aligned
// with the androidx.test versions Flutter already pins on the runtime classpath
// (AGP consistent resolution rejects mismatches).
if (dvmaAndroidTest) {
    dependencies {
        androidTestImplementation(libs.androidx.test.junit)
        androidTestImplementation(libs.androidx.test.runner)
        androidTestImplementation(libs.androidx.test.rules)
        androidTestImplementation(libs.androidx.test.uiautomator)
        androidTestImplementation(libs.androidx.test.espresso.core)
    }
}

flutter {
    source = "../.."
}
