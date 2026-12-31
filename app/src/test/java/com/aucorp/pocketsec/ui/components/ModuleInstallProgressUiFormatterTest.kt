package com.aucorp.pocketsec.ui.components

import com.aucorp.pocketsec.domain.ModuleBusyOperation
import com.aucorp.pocketsec.domain.ModuleInstallPhase
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Test

class ModuleInstallProgressUiFormatterTest {

    private val labels = InstallProgressLabels(
        preparing = "Preparing…",
        fetchingIndex = "Fetching package index…",
        downloading = "Downloading…",
        verifying = "Verifying…",
        extracting = "Extracting…",
        installing = "Installing…",
        finalizing = "Finalizing…",
    )

    @Test
    fun determinateDownloadFormatsPercentAndBytes(): Unit {
        val mbProgress = ModuleInstallProgressUiModel(
            phase = ModuleInstallPhase.DOWNLOADING,
            fraction = 0.42f,
            bytesDone = (12.2 * 1024.0 * 1024.0).toLong(),
            bytesTotal = (29.0 * 1024.0 * 1024.0).toLong(),
        )
        val formattedMb = ModuleInstallProgressUiFormatter.format(mbProgress, labels)
        assertEquals("Downloading…", formattedMb.leftLabel)
        assertEquals("42% (12.2 / 29.0 MB)", formattedMb.rightLabel)
        assertEquals("Downloading… 42% (12.2 / 29.0 MB)", formattedMb.fullText)
        assertEquals(0.42f, formattedMb.determinateFraction)

        val kbProgress = ModuleInstallProgressUiModel(
            phase = ModuleInstallPhase.DOWNLOADING,
            fraction = 0.5f,
            bytesDone = (128.0 * 1024.0).toLong(),
            bytesTotal = (256.0 * 1024.0).toLong(),
        )
        val formattedKb = ModuleInstallProgressUiFormatter.format(kbProgress, labels)
        assertEquals("50% (128.0 / 256.0 KB)", formattedKb.rightLabel)
    }

    @Test
    fun determinatePhasesFormatVerifyingExtractingInstallingAndFinalizing(): Unit {
        val verifying = ModuleInstallProgressUiFormatter.format(
            ModuleInstallProgressUiModel(phase = ModuleInstallPhase.VERIFYING, fraction = 0.82f),
            labels,
        )
        assertEquals("Verifying… 82%", verifying.fullText)

        val extracting = ModuleInstallProgressUiFormatter.format(
            ModuleInstallProgressUiModel(phase = ModuleInstallPhase.EXTRACTING, fraction = 0.94f),
            labels,
        )
        assertEquals("Extracting… 94%", extracting.fullText)

        val installing = ModuleInstallProgressUiFormatter.format(
            ModuleInstallProgressUiModel(
                phase = ModuleInstallPhase.INSTALLING_PACKAGES,
                fraction = 8f / 14f,
                stepCurrent = 8,
                stepTotal = 14,
            ),
            labels,
        )
        assertEquals("Installing… 57% (8/14)", installing.fullText)

        val finalizing = ModuleInstallProgressUiFormatter.format(
            ModuleInstallProgressUiModel(phase = ModuleInstallPhase.FINALIZING, fraction = 1f),
            labels,
        )
        assertEquals("Finalizing… 100%", finalizing.fullText)
    }

    @Test
    fun indeterminatePhasesNeverShowPercent(): Unit {
        val downloadUnknown = ModuleInstallProgressUiFormatter.format(
            ModuleInstallProgressUiModel(
                phase = ModuleInstallPhase.DOWNLOADING,
                fraction = null,
                bytesDone = (12.2 * 1024.0 * 1024.0).toLong(),
            ),
            labels,
        )
        assertEquals("Downloading…", downloadUnknown.leftLabel)
        assertEquals("12.2 MB", downloadUnknown.rightLabel)
        assertNull(downloadUnknown.determinateFraction)
        assertFalse(downloadUnknown.fullText.contains("%"))

        val fetching = ModuleInstallProgressUiFormatter.format(
            ModuleInstallProgressUiModel(phase = ModuleInstallPhase.FETCHING_INDEX, fraction = null),
            labels,
        )
        assertEquals("Fetching package index…", fetching.fullText)
        assertNull(fetching.rightLabel)

        val preparing = ModuleInstallProgressUiFormatter.format(
            ModuleInstallProgressUiModel(phase = ModuleInstallPhase.PREPARING, fraction = null),
            labels,
        )
        assertEquals("Preparing…", preparing.fullText)
        assertNull(preparing.rightLabel)

        val installing = ModuleInstallProgressUiFormatter.format(
            ModuleInstallProgressUiModel(phase = ModuleInstallPhase.INSTALLING_PACKAGES, fraction = null),
            labels,
        )
        assertEquals("Installing…", installing.fullText)
        assertNull(installing.rightLabel)
    }

    @Test
    fun boundaryAndNonFiniteFractionsAreSanitized(): Unit {
        val zero = ModuleInstallProgressUiFormatter.format(
            ModuleInstallProgressUiModel(phase = ModuleInstallPhase.DOWNLOADING, fraction = 0f),
            labels,
        )
        assertEquals(0f, zero.determinateFraction)
        assertEquals("0%", zero.rightLabel)

        val full = ModuleInstallProgressUiFormatter.format(
            ModuleInstallProgressUiModel(phase = ModuleInstallPhase.DOWNLOADING, fraction = 1f),
            labels,
        )
        assertEquals(1f, full.determinateFraction)
        assertEquals("100%", full.rightLabel)

        val negative = ModuleInstallProgressUiFormatter.format(
            ModuleInstallProgressUiModel(phase = ModuleInstallPhase.VERIFYING, fraction = -0.2f),
            labels,
        )
        assertEquals(0f, negative.determinateFraction)
        assertEquals("0%", negative.rightLabel)

        val over = ModuleInstallProgressUiFormatter.format(
            ModuleInstallProgressUiModel(phase = ModuleInstallPhase.EXTRACTING, fraction = 1.4f),
            labels,
        )
        assertEquals(1f, over.determinateFraction)
        assertEquals("100%", over.rightLabel)

        val nan = ModuleInstallProgressUiFormatter.format(
            ModuleInstallProgressUiModel(phase = ModuleInstallPhase.DOWNLOADING, fraction = Float.NaN),
            labels,
        )
        assertNull(nan.determinateFraction)
        assertNull(nan.rightLabel)

        val inf = ModuleInstallProgressUiFormatter.format(
            ModuleInstallProgressUiModel(
                phase = ModuleInstallPhase.DOWNLOADING,
                fraction = Float.POSITIVE_INFINITY,
            ),
            labels,
        )
        assertNull(inf.determinateFraction)
        assertNull(inf.rightLabel)
    }

    @Test
    fun formatBusyOperationNeverFlashesRemovingDuringInstallAndClearsStaleProgressOnUninstall(): Unit {
        val finalizing = ModuleInstallProgressUiModel(
            phase = ModuleInstallPhase.FINALIZING,
            fraction = 1f,
        )
        val installFinalizing = ModuleInstallProgressUiFormatter.formatBusyOperation(
            busyOperation = ModuleBusyOperation.INSTALLING,
            progress = finalizing,
            labels = labels,
            uninstallingLabel = "Removing…",
        )
        assertEquals("Finalizing… 100%", installFinalizing.fullText)
        assertFalse(installFinalizing.fullText.contains("Removing"))
        assertEquals(1f, installFinalizing.determinateFraction)

        val installInitial = ModuleInstallProgressUiFormatter.formatBusyOperation(
            busyOperation = ModuleBusyOperation.INSTALLING,
            progress = null,
            labels = labels,
            uninstallingLabel = "Removing…",
        )
        assertEquals("Preparing…", installInitial.fullText)
        assertFalse(installInitial.fullText.contains("Removing"))
        assertNull(installInitial.determinateFraction)

        val uninstallWithStaleProgress = ModuleInstallProgressUiFormatter.formatBusyOperation(
            busyOperation = ModuleBusyOperation.UNINSTALLING,
            progress = finalizing,
            labels = labels,
            uninstallingLabel = "Removing…",
        )
        assertEquals("Removing…", uninstallWithStaleProgress.leftLabel)
        assertNull(uninstallWithStaleProgress.rightLabel)
        assertNull(uninstallWithStaleProgress.determinateFraction)
    }
}
