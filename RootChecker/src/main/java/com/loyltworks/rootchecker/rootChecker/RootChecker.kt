package com.loyltworks.rootchecker.rootChecker

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import java.io.BufferedReader
import java.io.File
import java.io.InputStreamReader
import java.util.*

/**
 * Kotlin-only RootChecker — upgraded for deeper Magisk + hidden SU detection.
 * No native code required.
 */
object RootChecker {

    private const val BINARY_SU = "su"
    private const val BINARY_BUSYBOX = "busybox"

    private val knownRootApps = arrayOf(
        "com.noshufou.android.su",
        "com.thirdparty.superuser",
        "eu.chainfire.supersu",
        "com.koushikdutta.superuser",
        "com.zachspong.temprootremovejb",
        "com.ramdroid.appquarantine",
        "com.topjohnwu.magisk" // Magisk Manager
    )

    private val knownDangerousApps = arrayOf(
        "com.koushikdutta.rommanager",
        "com.dimonvideo.luckypatcher",
        "com.chelpus.lackypatch",
        "com.zachspong.temprootremovejb",
        "com.ramdroid.appquarantine"
    )

    private val knownRootCloakingApps = arrayOf(
        "com.devadvance.rootcloak",
        "com.devadvance.rootcloakplus",
        "com.saurik.substrate",
        "de.robv.android.xposed.installer",
        "com.zachspong.temprootremovejb",
        "com.ramdroid.appquarantine"
    )

    private val suPaths = arrayOf(
        "/sbin/", "/system/bin/", "/system/xbin/", "/vendor/bin/",
        "/system/sd/xbin/", "/data/local/xbin/", "/data/local/bin/",
        "/system/bin/failsafe/", "/data/local/", "/magisk/.core/bin/"
    )

    private val pathsThatShouldNotBeWritable = arrayOf(
        "/system", "/vendor", "/sbin", "/etc"
    )

    // --- Public API ---

    @JvmStatic
    fun isRooted(context: Context?): Boolean {
        if (context == null) return false

        return detectRootManagementApps(context) ||
                detectPotentiallyDangerousApps(context) ||
                detectRootCloakingApps(context) ||
                checkForBinary(BINARY_SU) ||
                checkForBinary(BINARY_BUSYBOX) ||
                checkForMagiskBinary() ||
                detectMagiskDirs() ||
                detectMagiskPackages(context) ||
                detectMagiskMounts() ||
                detectTestKeys() ||
                checkForDangerousProps() ||
                checkForRWPaths() ||
                checkSuExists() ||
                searchSuInPath()
    }

    // --- Root Detection Methods ---

    private fun detectTestKeys(): Boolean =
        Build.TAGS?.contains("test-keys") == true

    private fun detectRootManagementApps(context: Context): Boolean =
        isAnyPackageInstalled(context, knownRootApps)

    private fun detectPotentiallyDangerousApps(context: Context): Boolean =
        isAnyPackageInstalled(context, knownDangerousApps)

    private fun detectRootCloakingApps(context: Context): Boolean =
        isAnyPackageInstalled(context, knownRootCloakingApps)

    private fun checkForBinary(filename: String): Boolean =
        suPaths.any { File(it, filename).exists() }

    private fun checkSuExists(): Boolean {
        return try {
            val process = Runtime.getRuntime().exec(arrayOf("which", BINARY_SU))
            BufferedReader(InputStreamReader(process.inputStream)).use {
                it.readLine() != null
            }
        } catch (_: Exception) {
            false
        }
    }

    private fun searchSuInPath(): Boolean {
        val possibleCommands = listOf(
            "which su",
            "whereis su",
            "busybox which su"
        )
        for (cmd in possibleCommands) {
            try {
                val proc = Runtime.getRuntime().exec(cmd)
                val result = proc.inputStream.bufferedReader().readText()
                if (result.contains("/su", ignoreCase = true)) {
                    return true
                }
            } catch (_: Exception) {
            }
        }
        return false
    }

    private fun checkForDangerousProps(): Boolean {
        val dangerousProps = mapOf("ro.debuggable" to "1", "ro.secure" to "0")
        val props = readCommandOutput("getprop") ?: return false

        for (line in props) {
            for ((key, badVal) in dangerousProps) {
                if (line.contains(key) && line.contains("[$badVal]")) {
                    return true
                }
            }
        }
        return false
    }

    private fun checkForRWPaths(): Boolean {
        val lines = readCommandOutput("mount") ?: return false
        val sdk = Build.VERSION.SDK_INT

        for (line in lines) {
            val args = line.split(" ")
            if ((sdk <= Build.VERSION_CODES.M && args.size < 4) ||
                (sdk > Build.VERSION_CODES.M && args.size < 6)
            ) continue

            val mountPoint = if (sdk > Build.VERSION_CODES.M) args[2] else args[1]
            var mountOptions = if (sdk > Build.VERSION_CODES.M) args[5] else args[3]

            if (sdk > Build.VERSION_CODES.M) {
                mountOptions = mountOptions.replace("(", "").replace(")", "")
            }

            for (path in pathsThatShouldNotBeWritable) {
                if (mountPoint.equals(path, ignoreCase = true)) {
                    val opts = mountOptions.split(",")
                    if (opts.any { it.equals("rw", ignoreCase = true) }) return true
                }
            }
        }
        return false
    }

    // --- Magisk Detection ---

    private fun checkForMagiskBinary(): Boolean =
        checkForBinary("magisk")

    private fun detectMagiskDirs(): Boolean {
        val magiskDirs = listOf(
            "/sbin/.magisk/",
            "/data/adb/magisk/",
            "/cache/magisk.log",
            "/data/adb/magisk.img",
            "/data/adb/magisk_simple/"
        )
        return magiskDirs.any { File(it).exists() }
    }

    private fun detectMagiskPackages(context: Context): Boolean {
        val magiskPackages = arrayOf(
            "com.topjohnwu.magisk",
            "io.github.vvb2060.magisk",
            "com.topjohnwu.manager"
        )
        return isAnyPackageInstalled(context, magiskPackages)
    }

    private fun detectMagiskMounts(): Boolean {
        val mounts = readCommandOutput("mount") ?: return false
        return mounts.any { line ->
            line.contains("magisk", ignoreCase = true) ||
                    line.contains("/sbin/.magisk", ignoreCase = true)
        }
    }

    // --- Utility Methods ---

    private fun readCommandOutput(cmd: String): List<String>? {
        return try {
            val process = Runtime.getRuntime().exec(cmd)
            process.inputStream.bufferedReader().readLines()
        } catch (_: Exception) {
            null
        }
    }

    private fun isAnyPackageInstalled(context: Context, packages: Array<String>): Boolean {
        val pm = context.packageManager
        return packages.any {
            try {
                pm.getPackageInfo(it, 0)
                true
            } catch (_: PackageManager.NameNotFoundException) {
                false
            }
        }
    }
}
