package com.dvma

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.Build
import android.os.Debug
import android.util.Log
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.MethodChannel
import java.io.File
import java.net.InetSocketAddress
import java.net.Socket
import java.security.MessageDigest

/**
 * Native resilience probes for the resilience vulnerability modules.
 * FOR AUTHORIZED SECURITY-TRAINING USE ONLY.
 *
 * Each method performs an on-device check: it reads the filesystem, /proc maps,
 * Build fields, the debugger flag, and the app's signing certificate. The
 * findings are returned to Dart as a short human-readable string and mirrored
 * to logcat under [TAG] so the capture harness can pull them.
 *
 * The check runs on-device, but the app still gates on a client-side,
 * bypassable boolean in the Dart layer. Defeating that boolean is the bypass
 * exercise: the signal is sound, the gate is not.
 */
class ResilienceProbe(private val app: Context) {

    fun register(engine: FlutterEngine) {
        MethodChannel(engine.dartExecutor.binaryMessenger, CHANNEL)
            .setMethodCallHandler { call, result ->
                val finding = when (call.method) {
                    "rootCheck" -> rootCheck()
                    "fridaCheck" -> fridaCheck()
                    "emulatorCheck" -> emulatorCheck()
                    "debuggerCheck" -> debuggerCheck()
                    "tamperCheck" -> tamperCheck()
                    "runtimeCodeIntegrity" -> runtimeCodeIntegrity()
                    "binaryHardening" -> binaryHardening()
                    "installedPackages" -> installedPackages()
                    "virtualizationCheck" -> virtualizationCheck()
                    else -> null
                }
                if (finding == null) {
                    result.notImplemented()
                } else {
                    Log.w(TAG, "[${call.method}] $finding")
                    result.success(finding)
                }
            }
    }

    /**
     * root_jailbreak_detection_bypass: look for su binaries on the common root
     * paths, the "test-keys" marker in [Build.TAGS], and well-known root/su
     * manager packages actually installed. All reads of device state.
     */
    private fun rootCheck(): String {
        val suPaths = listOf(
            "/system/bin/su",
            "/system/xbin/su",
            "/sbin/su",
            "/system/su",
            "/system/bin/.ext/.su",
            "/system/xbin/mu",
            "/data/local/xbin/su",
            "/data/local/bin/su",
            "/data/local/su",
            "/su/bin/su",
            "/system/app/Superuser.apk",
        )
        val foundSu = suPaths.filter { runCatching { File(it).exists() }.getOrDefault(false) }

        val tags = Build.TAGS ?: ""
        val testKeys = tags.contains("test-keys")

        val rootPackages = listOf(
            "com.topjohnwu.magisk",
            "eu.chainfire.supersu",
            "com.noshufou.android.su",
            "com.koushikdutta.superuser",
            "com.thirdparty.superuser",
            "com.zachspong.temprootremovejb",
            "com.saurik.substrate",
        )
        val installedRootPkgs = rootPackages.filter { isPackageInstalled(it) }

        val compromised = foundSu.isNotEmpty() || testKeys || installedRootPkgs.isNotEmpty()
        return buildString {
            append("compromised=$compromised; ")
            append("suBinaries=${if (foundSu.isEmpty()) "none" else foundSu.joinToString(",")}; ")
            append("buildTags=$tags (testKeys=$testKeys); ")
            append("rootPackages=${if (installedRootPkgs.isEmpty()) "none" else installedRootPkgs.joinToString(",")}")
        }
    }

    /**
     * frida_detection_bypass: read this process's own memory map and look for
     * frida's injected libraries, then cheaply probe the default frida-server
     * port on localhost. Both are signals a running frida leaves behind.
     */
    private fun fridaCheck(): String {
        val mapMarkers = listOf("frida-gadget", "frida-agent", "libfrida", "frida", "gum-js-loop", "gmain")
        val hitLibs = mutableSetOf<String>()
        runCatching {
            File("/proc/self/maps").useLines { lines ->
                for (line in lines) {
                    for (m in mapMarkers) {
                        if (line.contains(m, ignoreCase = true)) hitLibs.add(m)
                    }
                }
            }
        }

        val fridaPort = 27042
        val portOpen = runCatching {
            Socket().use { s ->
                s.connect(InetSocketAddress("127.0.0.1", fridaPort), 120)
                true
            }
        }.getOrDefault(false)

        val detected = hitLibs.isNotEmpty() || portOpen
        return buildString {
            append("detected=$detected; ")
            append("mapMatches=${if (hitLibs.isEmpty()) "none" else hitLibs.joinToString(",")}; ")
            append("port$fridaPort=${if (portOpen) "open" else "closed"}")
        }
    }

    /**
     * emulator_detection_bypass: inspect Build fields for the generic /
     * goldfish / ranchu / sdk / emulator markers that stock emulator images set.
     */
    private fun emulatorCheck(): String {
        val fingerprint = Build.FINGERPRINT ?: ""
        val model = Build.MODEL ?: ""
        val manufacturer = Build.MANUFACTURER ?: ""
        val product = Build.PRODUCT ?: ""
        val hardware = Build.HARDWARE ?: ""
        val brand = Build.BRAND ?: ""
        val device = Build.DEVICE ?: ""

        val markers = mutableListOf<String>()
        if (fingerprint.startsWith("generic") || fingerprint.contains("vbox") ||
            fingerprint.contains("test-keys") || fingerprint.contains("emulator")
        ) markers.add("fingerprint=$fingerprint")
        if (model.contains("google_sdk") || model.contains("Emulator") ||
            model.contains("Android SDK built for") || model.contains("sdk_gphone")
        ) markers.add("model=$model")
        if (manufacturer.contains("Genymotion") || manufacturer.contains("unknown")) {
            markers.add("manufacturer=$manufacturer")
        }
        if (product.contains("sdk") || product.contains("google_sdk") ||
            product.contains("emulator") || product.contains("vbox") ||
            product.contains("ranchu")
        ) markers.add("product=$product")
        if (hardware.contains("goldfish") || hardware.contains("ranchu") ||
            hardware.contains("vbox")
        ) markers.add("hardware=$hardware")
        if (brand.startsWith("generic") || device.startsWith("generic") ||
            device.contains("emulator")
        ) markers.add("brand/device=$brand/$device")

        val isEmulator = markers.isNotEmpty()
        return buildString {
            append("emulator=$isEmulator; ")
            append("fingerprint=$fingerprint; model=$model; manufacturer=$manufacturer; ")
            append("product=$product; hardware=$hardware; ")
            append("markers=${if (markers.isEmpty()) "none" else markers.joinToString(" | ")}")
        }
    }

    /**
     * anti_debugging_bypass: query the two debugger signals Android
     * exposes - [Debug.isDebuggerConnected] and the FLAG_DEBUGGABLE app flag.
     */
    private fun debuggerCheck(): String {
        val debuggerConnected = Debug.isDebuggerConnected()
        val waitingForDebugger = Debug.waitingForDebugger()
        val debuggable = (app.applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE) != 0

        val detected = debuggerConnected || waitingForDebugger || debuggable
        return buildString {
            append("detected=$detected; ")
            append("debuggerConnected=$debuggerConnected; ")
            append("waitingForDebugger=$waitingForDebugger; ")
            append("flagDebuggable=$debuggable")
        }
    }

    /**
     * anti_tampering_integrity_bypass: read the app's *actual* signing
     * certificate from the PackageManager and return its SHA-256 digest - the
     * integrity anchor a genuine check would pin against.
     */
    private fun tamperCheck(): String {
        return runCatching {
            val pm = app.packageManager
            val pkg = app.packageName
            val signatures: Array<android.content.pm.Signature> =
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                    @Suppress("DEPRECATION")
                    val info = pm.getPackageInfo(pkg, PackageManager.GET_SIGNING_CERTIFICATES)
                    val sc = info.signingInfo
                    if (sc == null) emptyArray()
                    else if (sc.hasMultipleSigners()) sc.apkContentsSigners
                    else sc.signingCertificateHistory
                } else {
                    @Suppress("DEPRECATION", "PackageManagerGetSignatures")
                    pm.getPackageInfo(pkg, PackageManager.GET_SIGNATURES).signatures ?: emptyArray()
                }
            if (signatures.isEmpty()) {
                "package=$pkg; signingSha256=unavailable (no signatures)"
            } else {
                val digests = signatures.map { sha256Hex(it.toByteArray()) }
                "package=$pkg; signerCount=${signatures.size}; signingSha256=${digests.joinToString(",")}"
            }
        }.getOrElse { e ->
            "package=${app.packageName}; signingSha256=error (${e.javaClass.simpleName}: ${e.message})"
        }
    }

    /**
     * runtime_code_integrity_not_verified (MASWE-0058).
     *
     * Reports the runtime code-integrity facts the app could verify but
     * (in the vulnerable path) never does: the live signing-certificate
     * SHA-256, and the base.apk size + CRC-style digest of the loaded
     * code. The secure Dart path compares the live signing hash against a
     * pinned known-good value; the vulnerable path ignores all of this and
     * trusts a client flag. Every value here is measured at runtime, not
     * asserted.
     */
    private fun runtimeCodeIntegrity(): String {
        return runCatching {
            val pm = app.packageManager
            val pkg = app.packageName
            val signatures: Array<android.content.pm.Signature> =
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                    val info = pm.getPackageInfo(pkg, PackageManager.GET_SIGNING_CERTIFICATES)
                    val sc = info.signingInfo
                    when {
                        sc == null -> emptyArray()
                        sc.hasMultipleSigners() -> sc.apkContentsSigners
                        else -> sc.signingCertificateHistory
                    }
                } else {
                    @Suppress("DEPRECATION", "PackageManagerGetSignatures")
                    pm.getPackageInfo(pkg, PackageManager.GET_SIGNATURES).signatures ?: emptyArray()
                }
            val signingSha = signatures.firstOrNull()?.let { sha256Hex(it.toByteArray()) } ?: "none"

            val apkPath = app.applicationInfo.sourceDir
            val apk = java.io.File(apkPath)
            val apkSize = if (apk.exists()) apk.length() else -1L
            // Digest over the on-disk code container (first 1 MiB sampled
            // for speed) - a change to the shipped code changes this.
            val sampleSha = runCatching {
                java.io.FileInputStream(apk).use { fis ->
                    val md = java.security.MessageDigest.getInstance("SHA-256")
                    val buf = ByteArray(8192)
                    var read = 0
                    var total = 0
                    while (total < 1_048_576 && fis.read(buf).also { read = it } > 0) {
                        md.update(buf, 0, read); total += read
                    }
                    md.digest().joinToString("") { "%02x".format(it) }
                }
            }.getOrDefault("unavailable")

            "package=$pkg; liveSigningSha256=$signingSha; apkSizeBytes=$apkSize; " +
                "apkSampleSha256=$sampleSha (these are measured at runtime; the " +
                "vulnerable app never compares them to a known-good pin)"
        }.getOrElse { e ->
            "runtimeCodeIntegrity error (${e.javaClass.simpleName}: ${e.message})"
        }
    }

    /**
     * compiler_security_features_not_used (MASWE-0045).
     *
     * ELF introspection of a shipped native library: locates
     * libdvma_native.so in the app's nativeLibraryDir and reads its actual ELF
     * header plus on-disk markers to report the presence of PIE
     * (ET_DYN), RELRO (PT_GNU_RELRO), BIND_NOW, the stack-smashing protector
     * (__stack_chk_fail), and FORTIFY_SOURCE (_chk wrappers). Every flag is read
     * from the bytes on disk, not asserted.
     */
    private fun binaryHardening(): String {
        return runCatching {
            val (bytes, origin) = readNativeLib("libdvma_native.so")
                ?: return "libdvma_native.so not found in nativeLibraryDir or " +
                    "the APK (native lib not packaged for this ABI)"
            val isElf = bytes.size > 20 &&
                bytes[0].toInt() == 0x7f && bytes[1].toInt() == 'E'.code &&
                bytes[2].toInt() == 'L'.code && bytes[3].toInt() == 'F'.code
            if (!isElf) return "libdvma_native.so is not a valid ELF"
            val is64 = bytes[4].toInt() == 2
            val eType = (bytes[16].toInt() and 0xff) or ((bytes[17].toInt() and 0xff) shl 8)
            val pie = eType == 3 // ET_DYN

            val ascii = String(bytes, Charsets.ISO_8859_1)
            val hasStackChk = ascii.contains("__stack_chk_fail") ||
                ascii.contains("__stack_chk_guard")
            val hasFortify = ascii.contains("__memcpy_chk") ||
                ascii.contains("__strcpy_chk") || ascii.contains("__snprintf_chk")
            // PT_GNU_RELRO p_type 0x6474e552, little-endian on disk.
            val relroPattern = byteArrayOf(0x52, 0xe5.toByte(), 0x74, 0x64)
            val hasRelro = indexOf(bytes, relroPattern) >= 0

            "libdvma_native.so ($origin): elf64=$is64; PIE(ET_DYN)=$pie; " +
                "RELRO(PT_GNU_RELRO)=$hasRelro; stackCanary=$hasStackChk; " +
                "fortifySource=$hasFortify; sizeBytes=${bytes.size} " +
                "(all read from the shipped binary's bytes)"
        }.getOrElse { e ->
            "binaryHardening error (${e.javaClass.simpleName}: ${e.message})"
        }
    }

    /**
     * Returns the bytes of a shipped native library and where they were read
     * from. Prefers the extracted file under `nativeLibraryDir`; when the build
     * ships libs compressed inside the APK (`extractNativeLibs=false`, the AGP 8
     * default) that directory is empty, so this falls back to reading the entry
     * straight out of the APK zip for this device's primary ABI. Either way the
     * ELF bytes are the ones actually shipped - nothing is asserted.
     */
    private fun readNativeLib(name: String): Pair<ByteArray, String>? {
        val dir = app.applicationInfo.nativeLibraryDir
        val extracted = java.io.File(dir, name)
        if (extracted.exists()) {
            return extracted.readBytes() to "extracted:$dir"
        }
        // Fall back to the APK zip. Try this device's ABIs in order.
        val apk = app.applicationInfo.sourceDir ?: return null
        val abis = Build.SUPPORTED_ABIS?.toList() ?: listOf("arm64-v8a")
        java.util.zip.ZipFile(apk).use { zip ->
            for (abi in abis) {
                val entry = zip.getEntry("lib/$abi/$name") ?: continue
                zip.getInputStream(entry).use { ins ->
                    return ins.readBytes() to "apk:lib/$abi/$name"
                }
            }
        }
        return null
    }

    private fun indexOf(haystack: ByteArray, needle: ByteArray): Int {
        outer@ for (i in 0..(haystack.size - needle.size)) {
            for (j in needle.indices) {
                if (haystack[i + j] != needle[j]) continue@outer
            }
            return i
        }
        return -1
    }

    /**
     * malware_detection_absent: enumerate installed packages and screen
     * them against a known-hostile catalog, the environment scan the app could
     * run - the module's point is that it never gates on it.
     */
    private fun installedPackages(): String {
        val hostileCatalog = listOf(
            "com.evil.a11ygrabber",
            "com.evil.overlaykit",
            "com.cerberus.bot",
            "com.anubis.dropper",
            "com.metasploit.stage",
        )
        val installed = runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                app.packageManager.getInstalledPackages(
                    PackageManager.PackageInfoFlags.of(0),
                )
            } else {
                @Suppress("DEPRECATION")
                app.packageManager.getInstalledPackages(0)
            }.map { it.packageName }
        }.getOrDefault(emptyList())

        val flagged = hostileCatalog.filter { installed.contains(it) }
        return buildString {
            append("installedCount=${installed.size}; ")
            append("hostilePresent=${if (flagged.isEmpty()) "none" else flagged.joinToString(",")}; ")
            append("catalogScreened=${hostileCatalog.size}")
        }
    }

    /**
     * virtualization_detection_absent: read indicators that the app is
     * running inside an app-virtualization / cloning container - a work-profile
     * / dual-app user id != 0, and duplicate app-data paths under /data/data
     * or /data/user for this package. Reads of the running environment.
     */
    private fun virtualizationCheck(): String {
        val userId = android.os.Process.myUserHandle().hashCode()
        val pkg = app.packageName
        val dataPaths = listOf(
            "/data/data/$pkg",
            "/data/user/0/$pkg",
            "/data/user_de/0/$pkg",
        )
        val presentPaths = dataPaths.filter {
            runCatching { File(it).exists() }.getOrDefault(false)
        }
        val appDataDir = runCatching { app.applicationInfo.dataDir }.getOrDefault("")
        val nonStandardPath = appDataDir.isNotEmpty() &&
            !appDataDir.startsWith("/data/data/") &&
            !appDataDir.startsWith("/data/user/")

        val cloned = userId != 0 || nonStandardPath
        return buildString {
            append("clonedContainer=$cloned; ")
            append("userId=$userId; ")
            append("appDataDir=$appDataDir (nonStandard=$nonStandardPath); ")
            append("dataPathsPresent=${presentPaths.joinToString(",")}")
        }
    }

    private fun isPackageInstalled(pkg: String): Boolean = runCatching {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            app.packageManager.getPackageInfo(pkg, PackageManager.PackageInfoFlags.of(0))
        } else {
            @Suppress("DEPRECATION")
            app.packageManager.getPackageInfo(pkg, 0)
        }
        true
    }.getOrDefault(false)

    private fun sha256Hex(bytes: ByteArray): String {
        val md = MessageDigest.getInstance("SHA-256")
        val digest = md.digest(bytes)
        return digest.joinToString("") { "%02x".format(it) }
    }

    private companion object {
        const val CHANNEL = "dvma/resilience"
        const val TAG = EvidenceStore.TAG
    }
}
