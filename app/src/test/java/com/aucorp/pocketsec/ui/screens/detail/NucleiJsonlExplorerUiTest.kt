package com.aucorp.pocketsec.ui.screens.detail

import com.aucorp.pocketsec.core.explorer.NucleiFinding
import com.aucorp.pocketsec.core.explorer.NucleiSeverity
import com.aucorp.pocketsec.data.AssetReader
import com.aucorp.pocketsec.data.CatalogRepository
import com.aucorp.pocketsec.domain.model.ExplorerMode
import com.aucorp.pocketsec.ui.screens.terminal.InteractiveSessionUiPolicy
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class NucleiJsonlExplorerUiTest {

    private val repository = CatalogRepository(FileAssetReader(resolveAssetsDir()))

    @Test
    fun filterFindingsAndCountsHandleSeverityAndQuery(): Unit {
        val findings = listOf(
            NucleiFinding(
                templateId = "CVE-2024-1234",
                name = "Critical Auth Bypass",
                severity = NucleiSeverity.CRITICAL,
                matchedAt = "https://app.lab/admin",
                host = "app.lab",
                type = "http",
                tags = listOf("cve", "auth"),
            ),
            NucleiFinding(
                templateId = "exposed-git",
                name = "Git Config Exposure",
                severity = NucleiSeverity.MEDIUM,
                matchedAt = "https://app.lab/.git/config",
                host = "app.lab",
                type = "http",
                tags = listOf("exposure", "git"),
            ),
            NucleiFinding(
                templateId = "http-missing-headers",
                name = "Missing Security Headers",
                severity = NucleiSeverity.INFO,
                matchedAt = "https://other.lab/",
                host = "other.lab",
                type = "http",
                tags = listOf("headers"),
            ),
        )

        val counts = NucleiJsonlExplorerUiPolicy.countBySeverity(findings)
        assertEquals(1, counts[NucleiSeverity.CRITICAL])
        assertEquals(1, counts[NucleiSeverity.MEDIUM])
        assertEquals(1, counts[NucleiSeverity.INFO])
        assertEquals(null, counts[NucleiSeverity.HIGH])

        // No filter returns all findings
        assertEquals(3, NucleiJsonlExplorerUiPolicy.filterFindings(findings, NucleiExplorerFilterState()).size)

        // Severity filter
        val criticalOnly = NucleiJsonlExplorerUiPolicy.filterFindings(
            findings,
            NucleiExplorerFilterState(selectedSeverity = NucleiSeverity.CRITICAL),
        )
        assertEquals(listOf("CVE-2024-1234"), criticalOnly.map { it.templateId })

        // Query filter matches templateId, tag, URL, or host case-insensitively
        val byTag = NucleiJsonlExplorerUiPolicy.filterFindings(
            findings,
            NucleiExplorerFilterState(query = "EXPOSURE"),
        )
        assertEquals(listOf("exposed-git"), byTag.map { it.templateId })

        val byHost = NucleiJsonlExplorerUiPolicy.filterFindings(
            findings,
            NucleiExplorerFilterState(query = "other.lab"),
        )
        assertEquals(listOf("http-missing-headers"), byHost.map { it.templateId })

        // Combined filter returning empty
        assertTrue(
            NucleiJsonlExplorerUiPolicy.filterFindings(
                findings,
                NucleiExplorerFilterState(selectedSeverity = NucleiSeverity.CRITICAL, query = "git"),
            ).isEmpty()
        )
    }

    @Test
    fun nucleiManifestDeclaresJsonlExplorerAndInteractiveBadge(): Unit {
        val nuclei = repository.loadManifest("nuclei")
        assertEquals(ExplorerMode.NUCLEI_JSONL, nuclei.explorerMode)
        assertTrue(InteractiveSessionUiPolicy.shouldShowInteractiveBadge(nuclei))
        assertTrue(VisualExplorerUiPolicy.shouldShowOutputModeSelector(nuclei))
        assertEquals(OutputViewMode.EXPLORER, VisualExplorerUiPolicy.defaultOutputViewMode(nuclei))

        val templates = repository.loadManifest("nuclei-templates")
        assertEquals("usr/share/nuclei-templates", templates.resourceTargetDir)
        assertFalse(InteractiveSessionUiPolicy.shouldShowInteractiveBadge(templates))
    }

    private fun resolveAssetsDir(): File {
        val candidates = listOf(
            File("src/main/assets"),
            File("app/src/main/assets"),
        )
        return candidates.firstOrNull(File::isDirectory)
            ?: error("Could not locate app/src/main/assets from ${File(".").absolutePath}")
    }

    private class FileAssetReader(private val root: File) : AssetReader {
        override fun readText(assetPath: String): String =
            File(root, assetPath).readText(Charsets.UTF_8)
    }
}
