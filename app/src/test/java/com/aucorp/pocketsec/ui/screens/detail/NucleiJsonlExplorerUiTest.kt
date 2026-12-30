package com.aucorp.pocketsec.ui.screens.detail

import com.aucorp.pocketsec.core.ExecutionMode
import com.aucorp.pocketsec.core.explorer.NucleiFinding
import com.aucorp.pocketsec.core.explorer.NucleiSeverity
import com.aucorp.pocketsec.data.AssetReader
import com.aucorp.pocketsec.data.CatalogRepository
import com.aucorp.pocketsec.domain.CommandBuildException
import com.aucorp.pocketsec.domain.NucleiCommandPolicy
import com.aucorp.pocketsec.domain.NucleiTemplateCatalog
import com.aucorp.pocketsec.domain.model.ExplorerMode
import com.aucorp.pocketsec.ui.form.CommandPreview
import com.aucorp.pocketsec.ui.form.NucleiTemplateFormPolicy
import com.aucorp.pocketsec.ui.form.ToolFormStateReducer
import com.aucorp.pocketsec.ui.screens.store.StoreFilter
import com.aucorp.pocketsec.ui.screens.store.StoreModuleItem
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

    @Test
    fun nucleiTemplateFormPolicyAndCategorySelectionUpdatePreview(): Unit {
        // Policy visibility strictly scoped to nuclei + template_path.
        assertTrue(NucleiTemplateFormPolicy.shouldShowTemplateSelector("nuclei", "template_path"))
        assertFalse(NucleiTemplateFormPolicy.shouldShowTemplateSelector("nuclei", "target_url"))
        assertFalse(NucleiTemplateFormPolicy.shouldShowTemplateSelector("nmap", "template_path"))
        assertFalse(NucleiTemplateFormPolicy.shouldShowTemplateSelector("sqlite3", "db_file"))

        val curated = NucleiTemplateCatalog.CURATED_CATEGORIES
        assertEquals(curated, NucleiTemplateFormPolicy.resolveDisplayedCategories(true, curated))
        assertTrue(NucleiTemplateFormPolicy.resolveDisplayedCategories(false, curated).isEmpty())

        val cvesCategory = curated.first { it.id == "cves" }
        assertTrue(NucleiTemplateFormPolicy.isCategorySelected(cvesCategory.guestPath, cvesCategory))
        assertTrue(NucleiTemplateFormPolicy.isCategorySelected("${cvesCategory.guestPath}/ ", cvesCategory))
        assertFalse(NucleiTemplateFormPolicy.isCategorySelected("/work/custom.yaml", cvesCategory))

        // Tapping a category chip via onTextChanged updates -t and Live Command Preview immediately.
        val nuclei = repository.loadManifest("nuclei")
        val reducer = ToolFormStateReducer()
        var formState = reducer.initialState(nuclei, ExecutionMode.PROOT, isLowRamDevice = false)
        formState = reducer.onTextChanged(formState, "target_url", "https://target.lab").state
        formState = reducer.onTextChanged(formState, "template_path", cvesCategory.guestPath).state
        val categoryPreview = formState.preview as CommandPreview.Ready
        assertTrue(categoryPreview.argv.contains("-t"))
        assertTrue(categoryPreview.argv.contains(cvesCategory.guestPath))

        // Applying each nuclei preset updates -t and Live Command Preview immediately.
        assertTrue(nuclei.presets.isNotEmpty())
        for (preset in nuclei.presets) {
            val presetState = reducer.onApplyPreset(formState, preset).state
            val presetPreview = presetState.preview as CommandPreview.Ready
            val expectedTemplate = preset.values["template_path"]?.content?.trim()
            if (!expectedTemplate.isNullOrEmpty()) {
                assertEquals(expectedTemplate, presetState.values["template_path"])
                assertTrue(presetPreview.argv.contains(expectedTemplate))
            }
        }
    }

    @Test
    fun nucleiUninstalledTemplatesRejectsCuratedPathButAllowsCustomYaml(): Unit {
        val nuclei = repository.loadManifest("nuclei")
        val curatedPath = NucleiTemplateCatalog.CURATED_CATEGORIES.first().guestPath

        val rejected = runCatching {
            NucleiCommandPolicy.buildArgv(
                manifest = nuclei,
                values = mapOf(
                    "target_url" to "https://target.lab",
                    "template_path" to curatedPath,
                ),
                executionMode = ExecutionMode.PROOT,
                templatesInstalled = false,
            )
        }.exceptionOrNull()
        assertTrue(rejected is CommandBuildException)

        val customArgv = NucleiCommandPolicy.buildArgv(
            manifest = nuclei,
            values = mapOf(
                "target_url" to "https://target.lab",
                "template_path" to "/work/custom.yaml",
            ),
            executionMode = ExecutionMode.PROOT,
            templatesInstalled = false,
        )
        assertTrue(customArgv.contains("/work/custom.yaml"))
    }

    @Test
    fun storeFilterFindsNucleiTemplatesPackByQuery(): Unit {
        val items = repository.loadIndex().modules.map { entry ->
            StoreModuleItem(entry = entry, isInstalled = false)
        }
        val filtered = StoreFilter.filter(
            items = items,
            selectedCategory = null,
            installedOnly = false,
            query = "nuclei-templates",
        )
        assertEquals(listOf("nuclei-templates"), filtered.map { it.entry.id })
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
