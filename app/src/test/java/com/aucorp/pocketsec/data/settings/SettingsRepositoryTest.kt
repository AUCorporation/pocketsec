package com.aucorp.pocketsec.data.settings

import com.aucorp.pocketsec.AppContainer
import com.aucorp.pocketsec.core.ExecutionMode
import com.aucorp.pocketsec.data.AssetReader
import com.aucorp.pocketsec.data.CatalogRepository
import com.aucorp.pocketsec.domain.model.OutputTipLevel
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class SettingsRepositoryTest {

    @Test
    fun inMemorySettingsRepositoryDefaultsAndTransitionsCleanly() {
        val repo = InMemorySettingsRepository()

        assertEquals(AppSettings(), repo.settings.value)
        assertEquals(ThemeMode.SYSTEM, repo.settings.value.themeMode)
        assertFalse(repo.settings.value.amoledPureBlack)
        assertEquals(ExecutionMode.PROOT, repo.settings.value.executionMode)

        repo.setThemeMode(ThemeMode.DARK)
        assertEquals(ThemeMode.DARK, repo.settings.value.themeMode)

        repo.setAmoledPureBlack(true)
        assertTrue(repo.settings.value.amoledPureBlack)

        repo.setExecutionMode(ExecutionMode.ROOT)
        assertEquals(ExecutionMode.ROOT, repo.settings.value.executionMode)

        repo.setThemeMode(ThemeMode.LIGHT)
        repo.setAmoledPureBlack(false)
        repo.setExecutionMode(ExecutionMode.PROOT)
        assertEquals(
            AppSettings(
                themeMode = ThemeMode.LIGHT,
                amoledPureBlack = false,
                executionMode = ExecutionMode.PROOT,
            ),
            repo.settings.value,
        )
    }

    @Test
    fun defensiveSettingsParsersFallbackToSafeDefaultsOnUnknownValues() {
        assertEquals(ThemeMode.SYSTEM, SharedPreferencesSettingsRepository.parseThemeMode(null))
        assertEquals(ThemeMode.SYSTEM, SharedPreferencesSettingsRepository.parseThemeMode(""))
        assertEquals(ThemeMode.SYSTEM, SharedPreferencesSettingsRepository.parseThemeMode("NEON_INVALID"))
        assertEquals(ThemeMode.DARK, SharedPreferencesSettingsRepository.parseThemeMode("DARK"))

        assertEquals(ExecutionMode.PROOT, SharedPreferencesSettingsRepository.parseExecutionMode(null))
        assertEquals(ExecutionMode.PROOT, SharedPreferencesSettingsRepository.parseExecutionMode("INVALID"))
        assertEquals(ExecutionMode.ROOT, SharedPreferencesSettingsRepository.parseExecutionMode("ROOT"))
    }

    @Test
    fun enforceRootAvailabilityDowngradesStaleRootWhenSuAbsentAndPreservesWhenPresent() {
        val repoWithoutSu = InMemorySettingsRepository(
            AppSettings(executionMode = ExecutionMode.ROOT)
        )
        val downgraded = AppContainer.enforceRootAvailability(repoWithoutSu, suBinaryPresent = false)
        assertTrue("Expected stale ROOT mode to downgrade when su is absent", downgraded)
        assertEquals(ExecutionMode.PROOT, repoWithoutSu.settings.value.executionMode)

        val repoWithSu = InMemorySettingsRepository(
            AppSettings(executionMode = ExecutionMode.ROOT)
        )
        val preserved = AppContainer.enforceRootAvailability(repoWithSu, suBinaryPresent = true)
        assertFalse("Expected ROOT mode to be preserved when su is present", preserved)
        assertEquals(ExecutionMode.ROOT, repoWithSu.settings.value.executionMode)
    }

    @Test
    fun deserializesOutputTipsFromRealNmapManifest() {
        val assetsDir = listOf(File("src/main/assets"), File("app/src/main/assets"))
            .firstOrNull { it.isDirectory }
            ?: error("Unable to locate app/src/main/assets")

        val repository = CatalogRepository(
            assetReader = object : AssetReader {
                override fun readText(assetPath: String): String {
                    return File(assetsDir, assetPath).readText(Charsets.UTF_8)
                }
            }
        )

        val nmap = repository.loadManifest("nmap")
        assertTrue("Expected output_tips to be populated in nmap.json", nmap.outputTips.isNotEmpty())
        assertEquals(7, nmap.outputTips.size)

        val routeTip = nmap.outputTips.first { it.token == "Failed to determine route" }
        assertEquals(OutputTipLevel.WARNING, routeTip.level)

        val openTip = nmap.outputTips.first { it.token == "open" }
        assertEquals(OutputTipLevel.HIGHLIGHT, openTip.level)
        assertTrue(openTip.meaning.isNotBlank())

        val closedTip = nmap.outputTips.first { it.token == "closed" }
        assertEquals(OutputTipLevel.INFO, closedTip.level)

        val filteredTip = nmap.outputTips.first { it.token == "filtered" }
        assertEquals(OutputTipLevel.WARNING, filteredTip.level)
    }
}
