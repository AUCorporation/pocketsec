package com.aucorp.pocketsec.core.device

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class DeviceInspectorTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    @Test
    fun evaluatesLowRamThresholdAtExact4GiBBoundary() {
        val exactly4GiB = 4L * 1024L * 1024L * 1024L
        val under4GiB = 3L * 1024L * 1024L * 1024L
        val over4GiB = exactly4GiB + 1L

        assertTrue(
            DeviceInspector.evaluateDeviceProfile(under4GiB, listOf("arm64-v8a"), emptyList()).isLowRamDevice
        )
        assertTrue(
            DeviceInspector.evaluateDeviceProfile(exactly4GiB, listOf("arm64-v8a"), emptyList()).isLowRamDevice
        )
        assertFalse(
            DeviceInspector.evaluateDeviceProfile(over4GiB, listOf("arm64-v8a"), emptyList()).isLowRamDevice
        )
    }

    @Test
    fun prefersArm64OverArmeabiV7aAndHandlesUnsupportedAbis() {
        val both = DeviceInspector.evaluateDeviceProfile(
            totalRamBytes = 6L * 1024L * 1024L * 1024L,
            supportedAbis = listOf("armeabi-v7a", "arm64-v8a"),
            suSearchPaths = emptyList(),
        )
        assertEquals("arm64-v8a", both.preferredAbi)

        val v7Only = DeviceInspector.evaluateDeviceProfile(
            totalRamBytes = 3L * 1024L * 1024L * 1024L,
            supportedAbis = listOf("armeabi-v7a", "x86"),
            suSearchPaths = emptyList(),
        )
        assertEquals("armeabi-v7a", v7Only.preferredAbi)

        val unsupported = DeviceInspector.evaluateDeviceProfile(
            totalRamBytes = 3L * 1024L * 1024L * 1024L,
            supportedAbis = listOf("x86_64"),
            suSearchPaths = emptyList(),
        )
        assertNull(unsupported.preferredAbi)
    }

    @Test
    fun detectsExecutableSuPassivelyWithoutExecutingProcess() {
        val nonExecSu = tempFolder.newFile("non-exec-su").apply {
            writeText("not-executable")
            setExecutable(false, false)
        }
        val execSu = tempFolder.newFile("exec-su").apply {
            writeText("#!/bin/sh\nexit 42\n")
            setExecutable(true, true)
        }

        // Non-executable file must not be reported as available su.
        assertNull(DeviceInspector.detectSuBinary(listOf(nonExecSu.absolutePath)))

        // Executable file is detected passively by filesystem stat/canExecute only.
        val profile = DeviceInspector.evaluateDeviceProfile(
            totalRamBytes = 4L * 1024L * 1024L * 1024L,
            supportedAbis = listOf("arm64-v8a"),
            suSearchPaths = listOf(nonExecSu.absolutePath, execSu.absolutePath),
        )
        assertTrue(profile.suBinaryPresent)
        assertEquals(execSu.absolutePath, profile.suBinaryPath)
    }
}
