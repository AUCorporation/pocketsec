package com.aucorp.pocketsec.ui.form

import com.aucorp.pocketsec.core.ExecutionMode
import com.aucorp.pocketsec.data.AssetReader
import com.aucorp.pocketsec.data.CatalogRepository
import com.aucorp.pocketsec.domain.ModuleCategory
import com.aucorp.pocketsec.domain.SafeCommandBuilder
import com.aucorp.pocketsec.domain.model.InputFormat
import com.aucorp.pocketsec.domain.model.InstallSource
import com.aucorp.pocketsec.domain.model.ParameterType
import com.aucorp.pocketsec.domain.model.ToolManifest
import com.aucorp.pocketsec.domain.model.ToolParameter
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.File

class ToolFormStateReducerTest {

    private lateinit var nmapManifest: ToolManifest
    private lateinit var reducer: ToolFormStateReducer

    @Before
    fun setUp() {
        val repository = CatalogRepository(FileAssetReader(resolveAssetsDir()))
        nmapManifest = repository.loadManifest("nmap")
        reducer = ToolFormStateReducer()
    }

    @Test
    fun requiresRootRefusesToggleInProotAndEmitsSnackbar() {
        val initial = reducer.initialState(nmapManifest, ExecutionMode.PROOT, isLowRamDevice = false)

        val synResult = reducer.onToggleChanged(initial, "syn_scan", true)
        assertEquals(false, synResult.state.values["syn_scan"])
        assertEquals(
            listOf(FormEffect.ShowRootRequiredSnackbar("SYN Stealth Scan")),
            synResult.effects,
        )

        val osResult = reducer.onToggleChanged(initial, "os_detect", true)
        assertEquals(false, osResult.state.values["os_detect"])
        assertEquals(
            listOf(FormEffect.ShowRootRequiredSnackbar("OS Detection")),
            osResult.effects,
        )
    }

    @Test
    fun requiresRootAllowedInRootModeAndAutoDisabledOnSwitchToProot() {
        var state = reducer.initialState(nmapManifest, ExecutionMode.ROOT, isLowRamDevice = false)
        state = reducer.onTextChanged(state, "target", "10.10.10.10").state
        state = reducer.onToggleChanged(state, "syn_scan", true).state
        state = reducer.onToggleChanged(state, "os_detect", true).state

        assertEquals(true, state.values["syn_scan"])
        assertEquals(true, state.values["os_detect"])
        assertTrue(state.preview is CommandPreview.Ready)

        val downgraded = reducer.onExecutionModeChanged(state, ExecutionMode.PROOT).state
        assertEquals(ExecutionMode.PROOT, downgraded.executionMode)
        assertEquals(false, downgraded.values["syn_scan"])
        assertEquals(false, downgraded.values["os_detect"])
        val preview = downgraded.preview as CommandPreview.Ready
        assertEquals(
            SafeCommandBuilder.build(nmapManifest, downgraded.values, ExecutionMode.PROOT),
            preview.argv,
        )
        assertFalse(preview.argv.contains("-sS"))
        assertFalse(preview.argv.contains("-O"))
    }

    @Test
    fun highImpactWarningTracksLowRamAdvisory() {
        val normalDevice = reducer.initialState(nmapManifest, ExecutionMode.PROOT, isLowRamDevice = false)
        val normalEnabled = reducer.onToggleChanged(normalDevice, "all_ports", true).state
        val normalWarning = normalEnabled.activeHighImpactWarnings["all_ports"]
        assertTrue(normalWarning != null)
        assertFalse(normalWarning!!.includeLowRamAdvisory)

        val lowRamDevice = reducer.initialState(nmapManifest, ExecutionMode.PROOT, isLowRamDevice = true)
        val lowRamEnabled = reducer.onToggleChanged(lowRamDevice, "all_ports", true).state
        val lowRamWarning = lowRamEnabled.activeHighImpactWarnings["all_ports"]
        assertTrue(lowRamWarning != null)
        assertTrue(lowRamWarning!!.includeLowRamAdvisory)

        val cleared = reducer.onToggleChanged(lowRamEnabled, "all_ports", false).state
        assertTrue(cleared.activeHighImpactWarnings.isEmpty())
    }

    @Test
    fun bidirectionalConflictsClearOpposingParameters() {
        var state = reducer.initialState(nmapManifest, ExecutionMode.ROOT, isLowRamDevice = false)

        // syn_scan <-> tcp_connect
        state = reducer.onToggleChanged(state, "syn_scan", true).state
        assertEquals(true, state.values["syn_scan"])
        assertEquals(false, state.values["tcp_connect"])

        state = reducer.onToggleChanged(state, "tcp_connect", true).state
        assertEquals(true, state.values["tcp_connect"])
        assertEquals(false, state.values["syn_scan"])

        // all_ports <-> ports
        state = reducer.onToggleChanged(state, "all_ports", true).state
        assertEquals(true, state.values["all_ports"])
        assertTrue("all_ports" in state.activeHighImpactWarnings)

        state = reducer.onTextChanged(state, "ports", "80,443").state
        assertEquals("80,443", state.values["ports"])
        assertEquals(false, state.values["all_ports"])
        assertTrue(state.activeHighImpactWarnings.isEmpty())

        state = reducer.onToggleChanged(state, "all_ports", true).state
        assertEquals(true, state.values["all_ports"])
        assertFalse(state.values.containsKey("ports"))
    }

    @Test
    fun applyPresetPreservesTargetAndRespectsRootMode() {
        val quickPreset = nmapManifest.presets.first { it.id == "quick_service_scan" }
        val fullPreset = nmapManifest.presets.first { it.id == "full_tcp_sweep" }
        val stealthPreset = nmapManifest.presets.first { it.id == "stealth_syn_os" }

        // Quick service scan in PROOT
        var prootState = reducer.initialState(nmapManifest, ExecutionMode.PROOT, isLowRamDevice = true)
        prootState = reducer.onTextChanged(prootState, "target", "10.10.10.10").state
        val quickResult = reducer.onApplyPreset(prootState, quickPreset)
        assertTrue(quickResult.effects.isEmpty())
        assertEquals("10.10.10.10", quickResult.state.values["target"])
        val quickPreview = quickResult.state.preview as CommandPreview.Ready
        assertEquals(listOf("nmap", "-sT", "-sV", "-sC", "-Pn", "-T4", "10.10.10.10"), quickPreview.argv)
        assertEquals("nmap -sT -sV -sC -Pn -T4 10.10.10.10", quickPreview.displayCommand)

        // Full TCP sweep activates high-impact warning
        val fullResult = reducer.onApplyPreset(quickResult.state, fullPreset)
        assertTrue(fullResult.effects.isEmpty())
        assertEquals("10.10.10.10", fullResult.state.values["target"])
        assertTrue("all_ports" in fullResult.state.activeHighImpactWarnings)
        assertEquals(false, fullResult.state.values["service_version"])

        // Stealth SYN + OS in PROOT skips locked params and emits snackbar effects
        val stealthProot = reducer.onApplyPreset(fullResult.state, stealthPreset)
        assertEquals(false, stealthProot.state.values["syn_scan"])
        assertEquals(false, stealthProot.state.values["os_detect"])
        assertEquals(2, stealthProot.effects.size)
        assertTrue(stealthProot.effects.all { it is FormEffect.ShowRootRequiredSnackbar })

        // Stealth SYN + OS in ROOT applies all params cleanly
        var rootState = reducer.initialState(nmapManifest, ExecutionMode.ROOT, isLowRamDevice = false)
        rootState = reducer.onTextChanged(rootState, "target", "10.10.10.10").state
        val stealthRoot = reducer.onApplyPreset(rootState, stealthPreset)
        assertTrue(stealthRoot.effects.isEmpty())
        val stealthPreview = stealthRoot.state.preview as CommandPreview.Ready
        assertEquals(listOf("nmap", "-sS", "-O", "-sV", "-T3", "10.10.10.10"), stealthPreview.argv)
    }

    @Test
    fun previewMatchesSafeCommandBuilderAndRejectsInvalidTarget() {
        var state = reducer.initialState(nmapManifest, ExecutionMode.PROOT, isLowRamDevice = false)
        assertTrue(state.preview is CommandPreview.Invalid) // missing required target

        state = reducer.onTextChanged(state, "target", "10.10.10.10; id").state
        assertTrue(state.preview is CommandPreview.Invalid)

        state = reducer.onTextChanged(state, "target", "192.168.1.10").state
        state = reducer.onToggleChanged(state, "tcp_connect", true).state
        state = reducer.onSelectChanged(state, "timing", "-T4").state

        val preview = state.preview as CommandPreview.Ready
        assertEquals(
            SafeCommandBuilder.build(nmapManifest, state.values, ExecutionMode.PROOT),
            preview.argv,
        )
    }

    @Test
    fun displayCommandSingleQuotesUrlsWithQueryCharacters() {
        val urlManifest = ToolManifest(
            id = "curl-test",
            name = "Curl Test",
            category = ModuleCategory.WEB,
            binary = "curl",
            installSource = InstallSource.ALPINE_APK,
            packages = listOf("curl"),
            estimatedSizeMb = 1.0,
            guidePath = "guides/nmap.md",
            parameters = listOf(
                ToolParameter(
                    id = "silent",
                    label = "Silent",
                    flag = "-s",
                    type = ParameterType.TOGGLE,
                ),
                ToolParameter(
                    id = "url",
                    label = "URL",
                    type = ParameterType.TEXT,
                    inputFormat = InputFormat.URL,
                    required = true,
                ),
            ),
        )

        var state = reducer.initialState(urlManifest, ExecutionMode.PROOT, isLowRamDevice = false)
        state = reducer.onToggleChanged(state, "silent", true).state
        state = reducer.onTextChanged(state, "url", "https://target.lab/item.php?id=1&cmd=2").state

        val preview = state.preview as CommandPreview.Ready
        assertEquals(
            "curl -s 'https://target.lab/item.php?id=1&cmd=2'",
            preview.displayCommand,
        )

        // Plain host without shell metacharacters stays unquoted.
        state = reducer.onTextChanged(state, "url", "https://target.lab/index.html").state
        val plainPreview = state.preview as CommandPreview.Ready
        assertEquals("curl -s https://target.lab/index.html", plainPreview.displayCommand)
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
