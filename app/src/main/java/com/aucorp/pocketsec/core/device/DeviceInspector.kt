package com.aucorp.pocketsec.core.device

import android.app.ActivityManager
import android.content.Context
import android.os.Build
import java.io.File

/**
 * Hardware and environment capability profile used to tune low-RAM warnings, ABI selection,
 * and optional Root Mode visibility.
 */
data class DeviceProfile(
    val totalRamBytes: Long,
    val isLowRamDevice: Boolean,
    val supportedAbis: List<String>,
    val preferredAbi: String?,
    val suBinaryPresent: Boolean,
    val suBinaryPath: String?,
)

/**
 * Inspects device RAM, supported ABIs, and passive `su` binary presence without ever executing `su`.
 */
object DeviceInspector {

    const val LOW_RAM_THRESHOLD_BYTES: Long = 4L * 1024L * 1024L * 1024L // 4 GiB

    val DEFAULT_SU_PATHS: List<String> = listOf(
        "/system/bin/su",
        "/system/xbin/su",
        "/sbin/su",
        "/su/bin/su",
        "/vendor/bin/su",
        "/data/adb/ksu/bin/su",
        "/data/adb/ap/bin/su",
    )

    private val SUPPORTED_ABI_PRIORITY: List<String> = listOf(
        "arm64-v8a",
        "armeabi-v7a",
    )

    /**
     * Collects a [DeviceProfile] on Android using [ActivityManager.MemoryInfo] and [Build.SUPPORTED_ABIS].
     */
    fun inspect(context: Context): DeviceProfile {
        val activityManager = context.getSystemService(Context.ACTIVITY_SERVICE) as? ActivityManager
        val memoryInfo = ActivityManager.MemoryInfo()
        activityManager?.getMemoryInfo(memoryInfo)

        return evaluateDeviceProfile(
            totalRamBytes = memoryInfo.totalMem,
            supportedAbis = Build.SUPPORTED_ABIS?.toList().orEmpty(),
            suSearchPaths = DEFAULT_SU_PATHS,
        )
    }

    /**
     * Pure JVM-testable device capability evaluator.
     */
    fun evaluateDeviceProfile(
        totalRamBytes: Long,
        supportedAbis: List<String>,
        suSearchPaths: List<String> = DEFAULT_SU_PATHS,
    ): DeviceProfile {
        val normalizedRam = totalRamBytes.coerceAtLeast(0L)
        val isLowRam = normalizedRam <= LOW_RAM_THRESHOLD_BYTES
        val preferredAbi = SUPPORTED_ABI_PRIORITY.firstOrNull { it in supportedAbis }
        val suPath = detectSuBinary(suSearchPaths)

        return DeviceProfile(
            totalRamBytes = normalizedRam,
            isLowRamDevice = isLowRam,
            supportedAbis = supportedAbis,
            preferredAbi = preferredAbi,
            suBinaryPresent = suPath != null,
            suBinaryPath = suPath,
        )
    }

    /**
     * Passive filesystem check for an executable `su` binary.
     *
     * Never spawns a subprocess so no Superuser/Magisk prompt is triggered during inspection.
     */
    fun detectSuBinary(searchPaths: List<String> = DEFAULT_SU_PATHS): String? {
        return searchPaths.firstOrNull { candidate ->
            val file = File(candidate)
            file.isFile && file.canExecute()
        }
    }
}
