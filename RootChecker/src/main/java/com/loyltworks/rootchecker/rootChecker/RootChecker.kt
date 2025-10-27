package com.loyltworks.rootchecker.rootChecker

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import java.io.File
import java.io.BufferedReader
import java.io.InputStreamReader

object RootChecker {

    /*** Check if device seems rooted (Kotlin-only, no native libs) ***/
    @JvmStatic
    fun deviceIsRootedOrNot(context: Context?): Boolean {
        if (context == null) return false

        return detectTestKeys() ||
                checkSuExists() ||
                checkForSuBinary() ||
                detectRootManagementApps(context) ||
                detectDangerousProps() ||
                checkRWPaths()
    }

    // --- Individual lightweight checks ---

    private fun detectTestKeys(): Boolean {
        return Build.TAGS?.contains("test-keys") == true
    }

    private fun checkSuExists(): Boolean {
        return try {
            val process = Runtime.getRuntime().exec(arrayOf("which", "su"))
            BufferedReader(InputStreamReader(process.inputStream)).use { it.readLine() != null }
        } catch (_: Exception) {
            false
        }
    }

    private fun checkForSuBinary(): Boolean {
        val paths = arrayOf(
            "/sbin/", "/system/bin/", "/system/xbin/", "/data/local/xbin/",
            "/data/local/bin/", "/system/sd/xbin/", "/system/bin/failsafe/", "/data/local/"
        )
        return paths.any { File(it + "su").exists() }
    }

    private fun detectRootManagementApps(context: Context): Boolean {
        val rootApps = listOf(
            "com.noshufou.android.su",
            "com.thirdparty.superuser",
            "eu.chainfire.supersu",
            "com.koushikdutta.superuser",
            "com.zachspong.temprootremovejb",
            "com.ramdroid.appquarantine"
        )
        val pm = context.packageManager
        return rootApps.any {
            try { pm.getPackageInfo(it, 0); true } catch (_: PackageManager.NameNotFoundException) { false }
        }
    }

    private fun detectDangerousProps(): Boolean {
        return try {
            val props = Runtime.getRuntime().exec("getprop").inputStream.bufferedReader().readText()
            props.contains("ro.debuggable=[1]") || props.contains("ro.secure=[0]")
        } catch (_: Exception) {
            false
        }
    }

    private fun checkRWPaths(): Boolean {
        return try {
            val mounts = Runtime.getRuntime().exec("mount").inputStream.bufferedReader().readText()
            val dangerousMounts = listOf("/system", "/vendor", "/sbin", "/etc")
            dangerousMounts.any { mounts.contains("$it rw") }
        } catch (_: Exception) {
            false
        }
    }
}
