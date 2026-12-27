package com.aucorp.pocketsec.ui.form

import com.aucorp.pocketsec.core.ExecutionMode
import com.aucorp.pocketsec.data.AssetReader
import com.aucorp.pocketsec.data.CatalogRepository
import com.aucorp.pocketsec.domain.InteractiveExecutionPolicy
import com.aucorp.pocketsec.domain.ModuleCategory
import com.aucorp.pocketsec.domain.SafeCommandBuilder
import com.aucorp.pocketsec.domain.model.FilePickerMode
import com.aucorp.pocketsec.domain.model.InputFormat
import com.aucorp.pocketsec.domain.model.InstallSource
import com.aucorp.pocketsec.domain.model.LegalDistribution
import com.aucorp.pocketsec.domain.model.ModuleLegal
import com.aucorp.pocketsec.domain.model.ParameterType
import com.aucorp.pocketsec.domain.model.ResourceImpact
import com.aucorp.pocketsec.domain.model.ToolManifest
import com.aucorp.pocketsec.domain.model.ToolParameter
import com.aucorp.pocketsec.domain.model.ToolPreset
import kotlinx.serialization.json.JsonPrimitive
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
    fun prootInitialStateEnablesUnprivilegedAndSkipHostDiscoveryByDefault() {
        val initial = reducer.initialState(nmapManifest, ExecutionMode.PROOT, isLowRamDevice = false)
        assertEquals(true, initial.values["unprivileged_mode"])
        assertEquals(true, initial.values["skip_host_discovery"])
        assertFalse(initial.showProotCompatDisabledNotice)

        val withTarget = reducer.onTextChanged(initial, "target", "10.10.10.10").state
        val preview = withTarget.preview as CommandPreview.Ready
        assertTrue("--unprivileged" in preview.argv)
        assertTrue("-Pn" in preview.argv)
        assertEquals(
            SafeCommandBuilder.build(nmapManifest, withTarget.values, ExecutionMode.PROOT),
            preview.argv,
        )
    }

    @Test
    fun disablingUnprivilegedInProotShowsNoticeAndHidesWhenReEnabledOrInRoot() {
        val initial = reducer.initialState(nmapManifest, ExecutionMode.PROOT, isLowRamDevice = false)
        assertFalse(initial.showProotCompatDisabledNotice)

        val disabled = reducer.onToggleChanged(initial, "unprivileged_mode", false).state
        assertTrue(disabled.showProotCompatDisabledNotice)

        val reEnabled = reducer.onToggleChanged(disabled, "unprivileged_mode", true).state
        assertFalse(reEnabled.showProotCompatDisabledNotice)

        val inRoot = reducer.onExecutionModeChanged(disabled, ExecutionMode.ROOT).state
        assertFalse(inRoot.showProotCompatDisabledNotice)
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

        val osResult = reducer.onToggleChanged(initial, "os_detection", true)
        assertEquals(false, osResult.state.values["os_detection"])
        assertEquals(
            listOf(FormEffect.ShowRootRequiredSnackbar("OS Detection")),
            osResult.effects,
        )
    }

    @Test
    fun rootConflictsWithUnprivilegedAndRestoresCompatOnDowngradeToProot() {
        var state = reducer.initialState(nmapManifest, ExecutionMode.ROOT, isLowRamDevice = false)
        state = reducer.onTextChanged(state, "target", "10.10.10.10").state
        assertEquals(true, state.values["unprivileged_mode"])

        // Enabling syn_scan automatically disables unprivileged_mode
        state = reducer.onToggleChanged(state, "syn_scan", true).state
        assertEquals(true, state.values["syn_scan"])
        assertEquals(false, state.values["unprivileged_mode"])
        var preview = state.preview as CommandPreview.Ready
        assertTrue("-sS" in preview.argv)
        assertFalse("--unprivileged" in preview.argv)

        // Enabling unprivileged_mode back ON disables both syn_scan and os_detection
        state = reducer.onToggleChanged(state, "os_detection", true).state
        assertEquals(true, state.values["os_detection"])
        state = reducer.onToggleChanged(state, "unprivileged_mode", true).state
        assertEquals(true, state.values["unprivileged_mode"])
        assertEquals(false, state.values["syn_scan"])
        assertEquals(false, state.values["os_detection"])

        // Switch back to syn_scan, os_detection, and network_interface, then downgrade ROOT -> PROOT
        state = reducer.onToggleChanged(state, "syn_scan", true).state
        state = reducer.onToggleChanged(state, "os_detection", true).state
        state = reducer.onTextChanged(state, "network_interface", "wlan0").state
        val downgraded = reducer.onExecutionModeChanged(state, ExecutionMode.PROOT).state
        assertEquals(ExecutionMode.PROOT, downgraded.executionMode)
        assertEquals(false, downgraded.values["syn_scan"])
        assertEquals(false, downgraded.values["os_detection"])
        assertFalse(downgraded.values.containsKey("network_interface"))
        assertEquals(true, downgraded.values["unprivileged_mode"])
        assertFalse(downgraded.showProotCompatDisabledNotice)

        preview = downgraded.preview as CommandPreview.Ready
        assertEquals(
            SafeCommandBuilder.build(nmapManifest, downgraded.values, ExecutionMode.PROOT),
            preview.argv,
        )
        assertTrue("--unprivileged" in preview.argv)
        assertFalse("-sS" in preview.argv)
        assertFalse("-O" in preview.argv)
        assertFalse("-e" in preview.argv)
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
    fun applyV011PresetsPreserveTargetAndRespectRootMode() {
        val quickPreset = nmapManifest.presets.first { it.id == "ctf_quick_web" }
        val webPortsPreset = nmapManifest.presets.first { it.id == "web_ports_only" }
        val fullPreset = nmapManifest.presets.first { it.id == "full_tcp_sweep" }
        val deepRootPreset = nmapManifest.presets.first { it.id == "deep_root_scan" }

        // Quick CTF Scan in PROOT
        var prootState = reducer.initialState(nmapManifest, ExecutionMode.PROOT, isLowRamDevice = true)
        prootState = reducer.onTextChanged(prootState, "target", "10.10.10.10").state
        val quickResult = reducer.onApplyPreset(prootState, quickPreset)
        assertTrue(quickResult.effects.isEmpty())
        assertEquals("10.10.10.10", quickResult.state.values["target"])
        val quickPreview = quickResult.state.preview as CommandPreview.Ready
        assertEquals(
            listOf("nmap", "--unprivileged", "-sT", "-sV", "-sC", "-Pn", "-n", "-T4", "10.10.10.10"),
            quickPreview.argv,
        )

        // Web Ports Only preset
        val webResult = reducer.onApplyPreset(quickResult.state, webPortsPreset)
        assertTrue(webResult.effects.isEmpty())
        val webPreview = webResult.state.preview as CommandPreview.Ready
        assertEquals("80,443,8080,8443", webResult.state.values["ports"])
        assertTrue("--unprivileged" in webPreview.argv)
        assertTrue("-n" in webPreview.argv)

        // Full TCP sweep activates high-impact warning
        val fullResult = reducer.onApplyPreset(webResult.state, fullPreset)
        assertTrue(fullResult.effects.isEmpty())
        assertEquals("10.10.10.10", fullResult.state.values["target"])
        assertTrue("all_ports" in fullResult.state.activeHighImpactWarnings)
        assertFalse(fullResult.state.values.containsKey("ports"))

        // Deep Root preset in PROOT skips locked params, emits snackbars, and keeps unprivileged_mode ON
        val deepProot = reducer.onApplyPreset(fullResult.state, deepRootPreset)
        assertEquals(false, deepProot.state.values["syn_scan"])
        assertEquals(false, deepProot.state.values["os_detection"])
        assertEquals(true, deepProot.state.values["unprivileged_mode"])
        assertFalse(deepProot.state.showProotCompatDisabledNotice)
        assertEquals(2, deepProot.effects.size)
        assertTrue(deepProot.effects.all { it is FormEffect.ShowRootRequiredSnackbar })

        // Deep Root preset in ROOT omits --unprivileged and includes -sS -O
        var rootState = reducer.initialState(nmapManifest, ExecutionMode.ROOT, isLowRamDevice = false)
        rootState = reducer.onTextChanged(rootState, "target", "10.10.10.10").state
        val deepRoot = reducer.onApplyPreset(rootState, deepRootPreset)
        assertTrue(deepRoot.effects.isEmpty())
        val deepPreview = deepRoot.state.preview as CommandPreview.Ready
        assertEquals(listOf("nmap", "-sS", "-O", "-sV", "-T3", "10.10.10.10"), deepPreview.argv)
        assertFalse("--unprivileged" in deepPreview.argv)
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
            legal = ModuleLegal(
                licenseSpdx = "MIT",
                upstreamUrl = "https://curl.se/",
                licenseUrl = "https://curl.se/docs/copyright.html",
                distribution = LegalDistribution.RUNTIME_DOWNLOAD,
            ),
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

    @Test
    fun exiftoolAcceptsEphemeralWorkspacePathAndRejectsTraversal() {
        val repository = CatalogRepository(FileAssetReader(resolveAssetsDir()))
        val exiftoolManifest = repository.loadManifest("exiftool")

        var state = reducer.initialState(exiftoolManifest, ExecutionMode.PROOT, isLowRamDevice = false)
        assertTrue(state.preview is CommandPreview.Invalid)

        state = reducer.onTextChanged(state, "file_path", "/work/.ephemeral/exiftool/sample.jpg").state
        val preview = state.preview as CommandPreview.Ready
        assertEquals(listOf("exiftool", "/work/.ephemeral/exiftool/sample.jpg"), preview.argv)

        state = reducer.onTextChanged(state, "file_path", "/etc/passwd").state
        assertTrue(state.preview is CommandPreview.Invalid)

        state = reducer.onTextChanged(state, "file_path", "/work/../etc/passwd").state
        assertTrue(state.preview is CommandPreview.Invalid)
    }

    @Test
    fun ffufAcceptsUserWordlistPathAndBecomesInvalidWhenCleared() {
        val repository = CatalogRepository(FileAssetReader(resolveAssetsDir()))
        val ffufManifest = repository.loadManifest("ffuf")

        var state = reducer.initialState(ffufManifest, ExecutionMode.PROOT, isLowRamDevice = false)
        state = reducer.onTextChanged(state, "url", "http://10.10.10.10/FUZZ").state
        state = reducer.onTextChanged(state, "wordlist", "/work/wordlists/user/custom.txt").state

        val preview = state.preview as CommandPreview.Ready
        assertEquals(
            listOf("ffuf", "-u", "http://10.10.10.10/FUZZ", "-w", "/work/wordlists/user/custom.txt"),
            preview.argv,
        )

        // Simulates deleting the currently selected user wordlist.
        state = reducer.onTextChanged(state, "wordlist", "").state
        assertTrue(state.preview is CommandPreview.Invalid)
    }

    @Test
    fun netcatZeroIoPresetPreviewMatchesSafeCommandBuilder() {
        val repository = CatalogRepository(FileAssetReader(resolveAssetsDir()))
        val netcatManifest = repository.loadManifest("netcat")
        val preset = netcatManifest.presets.first { it.id == "tcp_port_check" }

        var state = reducer.initialState(netcatManifest, ExecutionMode.PROOT, isLowRamDevice = false)
        state = reducer.onTextChanged(state, "target", "scanme.nmap.org").state
        state = reducer.onApplyPreset(state, preset).state

        val preview = state.preview as CommandPreview.Ready
        assertEquals("nc -z -v -w 3 scanme.nmap.org 80", preview.displayCommand)
        assertEquals(
            listOf("nc", "-z", "-v", "-w", "3", "scanme.nmap.org", "80"),
            preview.argv,
        )
    }

    @Test
    fun netcatListenModePresetDisablesSourcePortAndClearsRemoteTarget() {
        val repository = CatalogRepository(FileAssetReader(resolveAssetsDir()))
        val netcatManifest = repository.loadManifest("netcat")
        val listenerPreset = netcatManifest.presets.first { it.id == "listener_4444" }

        var state = reducer.initialState(netcatManifest, ExecutionMode.PROOT, isLowRamDevice = false)
        state = reducer.onTextChanged(state, "target", "scanme.nmap.org").state
        state = reducer.onTextChanged(state, "source_port", "50000").state
        state = reducer.onApplyPreset(state, listenerPreset).state

        val preview = state.preview as CommandPreview.Ready
        assertEquals("nc -l -v 4444", preview.displayCommand)
        assertEquals(null, state.values["source_port"])
        assertEquals("Listen Mode", state.disabledByConflict["source_port"])

        // Programmatically setting Source Port clears Listen Mode so -l and -p never coexist.
        val afterProgrammaticSourcePort = reducer.onTextChanged(state, "source_port", "5555").state
        assertEquals("5555", afterProgrammaticSourcePort.values["source_port"])
        assertEquals(false, afterProgrammaticSourcePort.values["listen_mode"])
        assertEquals(null, afterProgrammaticSourcePort.disabledByConflict["source_port"])

        // Re-enabling Listen Mode clears Source Port and re-populates disabledByConflict.
        val afterListenOnAgain = reducer.onToggleChanged(afterProgrammaticSourcePort, "listen_mode", true).state
        assertEquals(null, afterListenOnAgain.values["source_port"])
        assertEquals("Listen Mode", afterListenOnAgain.disabledByConflict["source_port"])

        // Turning Listen Mode off re-enables Source Port.
        val afterListenOff = reducer.onToggleChanged(afterListenOnAgain, "listen_mode", false).state
        assertEquals(null, afterListenOff.disabledByConflict["source_port"])
    }

    @Test
    fun netcatLowSourcePortTriggersRootAndHighImpactWarningsInProotMode() {
        val repository = CatalogRepository(FileAssetReader(resolveAssetsDir()))
        val netcatManifest = repository.loadManifest("netcat")

        var state = reducer.initialState(netcatManifest, ExecutionMode.PROOT, isLowRamDevice = false)
        state = reducer.onTextChanged(state, "source_port", "80").state

        assertTrue("source_port" in state.lowPortRootWarnings)
        assertTrue("source_port" in state.activeHighImpactWarnings)
    }

    @Test
    fun netcatConnectModeBlankTargetProducesInvalidPreviewAndMarksMissingRequired() {
        val repository = CatalogRepository(FileAssetReader(resolveAssetsDir()))
        val netcatManifest = repository.loadManifest("netcat")
        val preset = netcatManifest.presets.first { it.id == "tcp_port_check" }

        var state = reducer.initialState(netcatManifest, ExecutionMode.PROOT, isLowRamDevice = false)
        state = reducer.onApplyPreset(state, preset).state

        val presetPreview = state.preview as CommandPreview.Invalid
        assertTrue(presetPreview.message.contains("Target Host or IP"))
        assertTrue(presetPreview.message.contains("Listen Mode"))
        assertTrue("target" in state.missingRequiredParameters)
        assertEquals("Listen Mode", state.missingRequiredUnlessLabels["target"])

        var plainState = reducer.initialState(netcatManifest, ExecutionMode.PROOT, isLowRamDevice = false)
        plainState = reducer.onTextChanged(plainState, "port", "80").state

        val plainPreview = plainState.preview as CommandPreview.Invalid
        assertTrue(plainPreview.message.contains("Target Host or IP"))
        assertTrue(plainPreview.message.contains("Listen Mode"))
        assertTrue("target" in plainState.missingRequiredParameters)
        assertEquals("Listen Mode", plainState.missingRequiredUnlessLabels["target"])
    }

    @Test
    fun netcatListenModeBlankTargetProducesReadyPreviewAndClearsMissingTarget() {
        val repository = CatalogRepository(FileAssetReader(resolveAssetsDir()))
        val netcatManifest = repository.loadManifest("netcat")
        val listenerPreset = netcatManifest.presets.first { it.id == "listener_4444" }

        var state = reducer.initialState(netcatManifest, ExecutionMode.PROOT, isLowRamDevice = false)
        state = reducer.onApplyPreset(state, listenerPreset).state

        val preview = state.preview as CommandPreview.Ready
        assertEquals("nc -l -v 4444", preview.displayCommand)
        assertTrue("target" !in state.missingRequiredParameters)
        assertEquals(null, state.missingRequiredUnlessLabels["target"])
    }

    @Test
    fun johnWordlistAndFormatPreviewMatchesSafeCommandBuilder() {
        val repository = CatalogRepository(FileAssetReader(resolveAssetsDir()))
        val johnManifest = repository.loadManifest("john")

        var state = reducer.initialState(johnManifest, ExecutionMode.PROOT, isLowRamDevice = false)
        state = reducer.onTextChanged(state, "wordlist", "/work/wordlists/user/10k-most-common.txt").state
        state = reducer.onTextChanged(state, "format", "Raw-MD5").state
        state = reducer.onTextChanged(state, "hash_file", "/work/.ephemeral/john/md5.txt").state

        val expectedArgv = listOf(
            "john",
            "--wordlist=/work/wordlists/user/10k-most-common.txt",
            "--format=Raw-MD5",
            "/work/.ephemeral/john/md5.txt",
        )
        val preview = state.preview as CommandPreview.Ready
        assertEquals(expectedArgv, SafeCommandBuilder.build(johnManifest, state.values, ExecutionMode.PROOT))
        assertEquals(expectedArgv, preview.argv)
        assertEquals(
            "john --wordlist=/work/wordlists/user/10k-most-common.txt --format=Raw-MD5 /work/.ephemeral/john/md5.txt",
            preview.displayCommand,
        )

        // Values containing spaces stay safely single-quoted in displayCommand while argv stays raw.
        state = reducer.onTextChanged(state, "format", "raw md5").state
        val spacedPreview = state.preview as CommandPreview.Ready
        assertEquals(
            listOf(
                "john",
                "--wordlist=/work/wordlists/user/10k-most-common.txt",
                "--format=raw md5",
                "/work/.ephemeral/john/md5.txt",
            ),
            spacedPreview.argv,
        )
        assertEquals(
            "john --wordlist=/work/wordlists/user/10k-most-common.txt '--format=raw md5' /work/.ephemeral/john/md5.txt",
            spacedPreview.displayCommand,
        )
    }

    @Test
    fun johnShowCrackedConflictsWithAttackModesButAllowsFormat() {
        val repository = CatalogRepository(FileAssetReader(resolveAssetsDir()))
        val johnManifest = repository.loadManifest("john")

        var state = reducer.initialState(johnManifest, ExecutionMode.PROOT, isLowRamDevice = false)
        state = reducer.onTextChanged(state, "hash_file", "/work/.ephemeral/john/md5.txt").state
        state = reducer.onTextChanged(state, "format", "Raw-MD5").state
        state = reducer.onTextChanged(state, "wordlist", "/work/wordlists/user/10k-most-common.txt").state
        state = reducer.onToggleChanged(state, "show_cracked", true).state

        assertEquals(null, state.values["wordlist"])
        assertEquals(false, state.values["incremental"])
        assertEquals("Show Cracked Passwords", state.disabledByConflict["wordlist"])
        assertEquals("Raw-MD5", state.values["format"])

        val preview = state.preview as CommandPreview.Ready
        assertEquals(
            "john --show --format=Raw-MD5 /work/.ephemeral/john/md5.txt",
            preview.displayCommand,
        )
        assertEquals(
            listOf("john", "--show", "--format=Raw-MD5", "/work/.ephemeral/john/md5.txt"),
            preview.argv,
        )

        // Enabling incremental then show_cracked also clears incremental.
        state = reducer.onToggleChanged(state, "incremental", true).state
        assertEquals(false, state.values["show_cracked"])
        state = reducer.onToggleChanged(state, "show_cracked", true).state
        assertEquals(false, state.values["incremental"])
    }

    @Test
    fun johnEnableRulesShowsHighImpactWarningRequiresWordlistAndConflictsWithModes() {
        val repository = CatalogRepository(FileAssetReader(resolveAssetsDir()))
        val johnManifest = repository.loadManifest("john")

        // On low-RAM devices, enable_rules populates activeHighImpactWarnings with low-RAM advisory.
        var state = reducer.initialState(johnManifest, ExecutionMode.PROOT, isLowRamDevice = true)
        state = reducer.onTextChanged(state, "hash_file", "/work/.ephemeral/john/md5.txt").state
        state = reducer.onToggleChanged(state, "enable_rules", true).state

        val warning = state.activeHighImpactWarnings["enable_rules"]
        assertTrue(warning != null)
        assertEquals(true, warning?.includeLowRamAdvisory)
        assertTrue(state.preview is CommandPreview.Invalid)

        // Adding wordlist makes the command Ready and matches SafeCommandBuilder 1:1.
        state = reducer.onTextChanged(state, "wordlist", "/work/wordlists/user/10k-most-common.txt").state
        val preview = state.preview as CommandPreview.Ready
        assertEquals(
            SafeCommandBuilder.build(johnManifest, state.values, ExecutionMode.PROOT),
            preview.argv,
        )
        assertEquals(
            listOf(
                "john",
                "--wordlist=/work/wordlists/user/10k-most-common.txt",
                "--rules",
                "/work/.ephemeral/john/md5.txt",
            ),
            preview.argv,
        )

        // Symmetric conflict: enabling incremental clears enable_rules.
        state = reducer.onToggleChanged(state, "incremental", true).state
        assertEquals(false, state.values["enable_rules"])

        // Re-enable rules + wordlist, then enabling show_cracked clears enable_rules.
        state = reducer.onTextChanged(state, "wordlist", "/work/wordlists/user/10k-most-common.txt").state
        state = reducer.onToggleChanged(state, "enable_rules", true).state
        assertEquals(true, state.values["enable_rules"])
        state = reducer.onToggleChanged(state, "show_cracked", true).state
        assertEquals(false, state.values["enable_rules"])
    }

    @Test
    fun ffufVhostDiscoveryPresetPreviewMatchesSafeCommandBuilderAndRejectsMissingFuzz() {
        val repository = CatalogRepository(FileAssetReader(resolveAssetsDir()))
        val ffufManifest = repository.loadManifest("ffuf")
        val preset = ffufManifest.presets.first { it.id == "vhost_discovery" }

        var state = reducer.initialState(ffufManifest, ExecutionMode.PROOT, isLowRamDevice = false)
        state = reducer.onApplyPreset(state, preset).state

        val preview = state.preview as CommandPreview.Ready
        assertEquals(
            SafeCommandBuilder.build(ffufManifest, state.values, ExecutionMode.PROOT),
            preview.argv,
        )
        assertEquals(
            listOf(
                "ffuf",
                "-u", "https://example.com",
                "-H", "Host: FUZZ.example.com",
                "-w", "/usr/share/wordlists/ctf-mini-wordlists/dirb-2.22/wordlists/common.txt",
                "-t", "20",
            ),
            preview.argv,
        )
        assertEquals(
            "ffuf -u https://example.com -H 'Host: FUZZ.example.com' -w /usr/share/wordlists/ctf-mini-wordlists/dirb-2.22/wordlists/common.txt -t 20",
            preview.displayCommand,
        )

        // Removing custom_header leaves url without FUZZ anywhere -> Invalid preview.
        state = reducer.onTextChanged(state, "custom_header", "").state
        assertTrue(state.preview is CommandPreview.Invalid)
    }

    @Test
    fun netcatForceIpv4TogglePreviewMatchesSafeCommandBuilder() {
        val repository = CatalogRepository(FileAssetReader(resolveAssetsDir()))
        val netcatManifest = repository.loadManifest("netcat")

        var state = reducer.initialState(netcatManifest, ExecutionMode.PROOT, isLowRamDevice = false)
        state = reducer.onTextChanged(state, "target", "scanme.nmap.org").state
        state = reducer.onTextChanged(state, "port", "80").state
        state = reducer.onToggleChanged(state, "zero_io", true).state
        state = reducer.onToggleChanged(state, "force_ipv4", true).state

        val preview = state.preview as CommandPreview.Ready
        assertEquals(
            SafeCommandBuilder.build(netcatManifest, state.values, ExecutionMode.PROOT),
            preview.argv,
        )
        assertTrue("-4" in preview.argv)
        assertEquals("nc -z -4 scanme.nmap.org 80", preview.displayCommand)
    }

    @Test
    fun tcpdumpRootlessModeLocksLiveCaptureButAllowsPcapReadAndRootUnlocksInterface() {
        val repository = CatalogRepository(FileAssetReader(resolveAssetsDir()))
        val tcpdumpManifest = repository.loadManifest("tcpdump")

        var prootState = reducer.initialState(tcpdumpManifest, ExecutionMode.PROOT, isLowRamDevice = false)
        val rootParamIds = tcpdumpManifest.parameters.filter { it.requiresRoot }.map { it.id }.toSet()
        assertTrue("interface_name" in rootParamIds)
        assertTrue("no_promiscuous" in rootParamIds)
        assertTrue("snaplen" in rootParamIds)
        assertFalse("read_file" in rootParamIds)

        // Attempting to enable live-capture params in PROOT emits ShowRootRequiredSnackbar.
        val ifaceAttempt = reducer.onTextChanged(prootState, "interface_name", "any")
        assertTrue(ifaceAttempt.effects.any { it is FormEffect.ShowRootRequiredSnackbar })
        val noPromiscAttempt = reducer.onToggleChanged(prootState, "no_promiscuous", true)
        assertTrue(noPromiscAttempt.effects.any { it is FormEffect.ShowRootRequiredSnackbar })
        val snaplenAttempt = reducer.onTextChanged(prootState, "snaplen", "65535")
        assertTrue(snaplenAttempt.effects.any { it is FormEffect.ShowRootRequiredSnackbar })

        // Offline PCAP reading works cleanly in rootless PROOT mode.
        prootState = reducer.onTextChanged(prootState, "read_file", "/work/capture.pcap").state
        prootState = reducer.onTextChanged(prootState, "bpf_filter", "tcp and port 443").state
        val prootPreview = prootState.preview as CommandPreview.Ready
        assertEquals(
            SafeCommandBuilder.build(tcpdumpManifest, prootState.values, ExecutionMode.PROOT),
            prootPreview.argv,
        )

        // In ROOT mode, live capture interface unlocks and clears read_file via conflicts_with.
        var rootState = reducer.initialState(tcpdumpManifest, ExecutionMode.ROOT, isLowRamDevice = false)
        rootState = reducer.onTextChanged(rootState, "read_file", "/work/capture.pcap").state
        rootState = reducer.onTextChanged(rootState, "interface_name", "any").state
        assertEquals(null, rootState.values["read_file"])
        val rootPreview = rootState.preview as CommandPreview.Ready
        assertEquals(
            SafeCommandBuilder.build(tcpdumpManifest, rootState.values, ExecutionMode.ROOT),
            rootPreview.argv,
        )
    }

    @Test
    fun phaseBModulesExposeHighImpactWordlistPickersLicenseNotesAndCleanPreviews() {
        val repository = CatalogRepository(FileAssetReader(resolveAssetsDir()))
        val hydraManifest = repository.loadManifest("hydra")
        val niktoManifest = repository.loadManifest("nikto")
        val aircrackManifest = repository.loadManifest("aircrack-ng")
        val sslscanManifest = repository.loadManifest("sslscan")

        assertEquals(ResourceImpact.HIGH, hydraManifest.resourceImpact)
        assertEquals(ResourceImpact.HIGH, niktoManifest.resourceImpact)
        assertEquals(ResourceImpact.HIGH, aircrackManifest.resourceImpact)
        assertEquals(ResourceImpact.NORMAL, sslscanManifest.resourceImpact)

        assertEquals(
            FilePickerMode.PERSISTENT_WORDLIST,
            hydraManifest.parameters.first { it.id == "username_list" }.filePicker?.mode,
        )
        assertEquals(
            FilePickerMode.PERSISTENT_WORDLIST,
            hydraManifest.parameters.first { it.id == "password_list" }.filePicker?.mode,
        )
        assertEquals(
            FilePickerMode.PERSISTENT_WORDLIST,
            aircrackManifest.parameters.first { it.id == "wordlist" }.filePicker?.mode,
        )

        val niktoNotes = niktoManifest.legal.licenseNotes.orEmpty()
        assertTrue(niktoNotes.contains("LibWhisker"))
        assertTrue(niktoNotes.contains("databases/"))

        var niktoState = reducer.initialState(niktoManifest, ExecutionMode.PROOT, isLowRamDevice = false)
        niktoState = reducer.onTextChanged(niktoState, "target", "http://10.10.10.10").state
        val niktoPreview = niktoState.preview as CommandPreview.Ready
        assertTrue("-nointeractive" in niktoPreview.argv)
        val askIndex = niktoPreview.argv.indexOf("-ask")
        assertTrue(askIndex >= 0 && niktoPreview.argv.getOrNull(askIndex + 1) == "no")
        assertEquals(
            SafeCommandBuilder.build(niktoManifest, niktoState.values, ExecutionMode.PROOT),
            niktoPreview.argv,
        )

        var sslscanState = reducer.initialState(sslscanManifest, ExecutionMode.PROOT, isLowRamDevice = false)
        sslscanState = reducer.onTextChanged(sslscanState, "target", "example.com:8443").state
        sslscanState = reducer.onTextChanged(sslscanState, "connect_timeout", "5").state
        val sslscanPreview = sslscanState.preview as CommandPreview.Ready
        assertEquals(
            SafeCommandBuilder.build(sslscanManifest, sslscanState.values, ExecutionMode.PROOT),
            sslscanPreview.argv,
        )
        assertTrue("--connect-timeout=5" in sslscanPreview.argv)
        assertTrue(sslscanPreview.displayCommand.contains("--connect-timeout=5"))
        assertFalse(sslscanPreview.displayCommand.contains("'--connect-timeout=5'"))
    }

    @Test
    fun subfinderCardIsLightweightWhileAllSourcesParamShowsHighWarningAndDomainConflicts() {
        val repository = CatalogRepository(FileAssetReader(resolveAssetsDir()))
        val subfinderManifest = repository.loadManifest("subfinder")

        assertFalse(subfinderManifest.requiresRootAny)
        assertEquals(ResourceImpact.NORMAL, subfinderManifest.resourceImpact)
        assertEquals(
            ResourceImpact.HIGH,
            subfinderManifest.parameters.first { it.id == "use_all_sources" }.resourceImpact,
        )

        var state = reducer.initialState(subfinderManifest, ExecutionMode.PROOT, isLowRamDevice = true)
        // Both domain (-d) and domain_list (-dL) empty -> required_unless makes preview Invalid.
        assertTrue(state.preview is CommandPreview.Invalid)

        // Setting domain makes preview Ready matching SafeCommandBuilder 1:1.
        state = reducer.onTextChanged(state, "domain", "example.com").state
        val readyPreview = state.preview as CommandPreview.Ready
        assertEquals(
            SafeCommandBuilder.build(subfinderManifest, state.values, ExecutionMode.PROOT),
            readyPreview.argv,
        )
        assertTrue("-d" in readyPreview.argv && "example.com" in readyPreview.argv)

        // Toggling use_all_sources ON populates activeHighImpactWarnings with low-RAM advisory.
        state = reducer.onToggleChanged(state, "use_all_sources", true).state
        val warning = state.activeHighImpactWarnings["use_all_sources"]
        assertTrue(warning != null)
        assertEquals(true, warning?.includeLowRamAdvisory)

        // Symmetric conflict between -d and -dL.
        state = reducer.onTextChanged(state, "domain_list", "/work/domains.txt").state
        assertEquals(null, state.values["domain"])
        assertEquals("/work/domains.txt", state.values["domain_list"])

        state = reducer.onTextChanged(state, "domain", "sub.example.com").state
        assertEquals(null, state.values["domain_list"])
        assertEquals("sub.example.com", state.values["domain"])
    }

    @Test
    fun searchsploitExposesLicenseNotesValidatesQueryCveEdbIdAndMatchesSafeCommandBuilder() {
        val repository = CatalogRepository(FileAssetReader(resolveAssetsDir()))
        val searchsploitManifest = repository.loadManifest("searchsploit")

        assertFalse(searchsploitManifest.requiresRootAny)
        assertEquals(ResourceImpact.NORMAL, searchsploitManifest.resourceImpact)
        val notes = searchsploitManifest.legal.licenseNotes.orEmpty()
        assertTrue(notes.contains("files_exploits.csv"))
        assertTrue(notes.contains("LICENSE.md"))

        // All of query, cve, edb_id blank -> Invalid preview via required_unless.
        var state = reducer.initialState(searchsploitManifest, ExecutionMode.PROOT, isLowRamDevice = false)
        assertTrue(state.preview is CommandPreview.Invalid)

        // Query + platform + default limit (30) + default show_urls (--www).
        state = reducer.onTextChanged(state, "query", "apache 2.4").state
        state = reducer.onSelectChanged(state, "platform", "linux").state
        val queryPreview = state.preview as CommandPreview.Ready
        assertEquals(
            SafeCommandBuilder.build(searchsploitManifest, state.values, ExecutionMode.PROOT),
            queryPreview.argv,
        )
        assertEquals(
            listOf(
                "pocketsec-searchsploit",
                "--query", "apache 2.4",
                "--platform", "linux",
                "--limit", "30",
                "--www",
            ),
            queryPreview.argv,
        )
        assertEquals(
            "pocketsec-searchsploit --query 'apache 2.4' --platform linux --limit 30 --www",
            queryPreview.displayCommand,
        )

        // CVE normalization: cve-2021-44228 -> CVE-2021-44228.
        state = reducer.onTextChanged(state, "cve", "cve-2021-44228").state
        val cvePreview = state.preview as CommandPreview.Ready
        assertEquals(
            SafeCommandBuilder.build(searchsploitManifest, state.values, ExecutionMode.PROOT),
            cvePreview.argv,
        )
        assertTrue("CVE-2021-44228" in cvePreview.argv)
        assertTrue(cvePreview.displayCommand.contains("CVE-2021-44228"))

        // Setting edb_id clears conflicting query and cve.
        state = reducer.onTextChanged(state, "edb_id", "50383").state
        assertEquals(null, state.values["query"])
        assertEquals(null, state.values["cve"])
        assertEquals("50383", state.values["edb_id"])
    }

    @Test
    fun niktoPresetsPreserveTargetResetOptionsAndOmitNoLookup() {
        val repository = CatalogRepository(FileAssetReader(resolveAssetsDir()))
        val niktoManifest = repository.loadManifest("nikto")
        val httpsPreset = niktoManifest.presets.first { it.id == "https_header_misconfig" }
        val quickPreset = niktoManifest.presets.first { it.id == "quick_web_audit" }

        var state = reducer.initialState(niktoManifest, ExecutionMode.PROOT, isLowRamDevice = false)
        assertEquals(false, state.values["no_lookup"])
        state = reducer.onTextChanged(state, "target", "testphp.vulnweb.com").state

        // Apply https_header_misconfig: target preserved, port/force_ssl/tuning applied, no -nolookup.
        state = reducer.onApplyPreset(state, httpsPreset).state
        assertEquals("testphp.vulnweb.com", state.values["target"])
        assertEquals("443", state.values["port"])
        assertEquals(true, state.values["force_ssl"])
        assertEquals("2", state.values["tuning"])
        assertEquals(false, state.values["no_lookup"])
        val httpsPreview = state.preview as CommandPreview.Ready
        assertTrue(httpsPreview.displayCommand.startsWith("nikto.pl -h testphp.vulnweb.com"))
        assertFalse("-nolookup" in httpsPreview.argv)

        // Switch to quick_web_audit: target still preserved, port cleared, force_ssl reset, still no -nolookup.
        state = reducer.onApplyPreset(state, quickPreset).state
        assertEquals("testphp.vulnweb.com", state.values["target"])
        assertEquals("123b", state.values["tuning"])
        assertEquals(null, state.values["port"])
        assertEquals(false, state.values["force_ssl"])
        assertEquals(false, state.values["no_lookup"])
        val quickPreview = state.preview as CommandPreview.Ready
        assertTrue(quickPreview.displayCommand.startsWith("nikto.pl -h testphp.vulnweb.com"))
        assertFalse("-nolookup" in quickPreview.argv)
    }

    @Test
    fun listenAndRootConflictsClearPreservedTargetsSafelyOnPresetApply() {
        val repository = CatalogRepository(FileAssetReader(resolveAssetsDir()))
        val netcatManifest = repository.loadManifest("netcat")
        val listenerPreset = netcatManifest.presets.first { it.id == "listener_4444" }

        // Real listener_4444 clears target via explicit empty string.
        var ncState = reducer.initialState(netcatManifest, ExecutionMode.PROOT, isLowRamDevice = false)
        ncState = reducer.onTextChanged(ncState, "target", "10.0.0.5").state
        ncState = reducer.onApplyPreset(ncState, listenerPreset).state
        assertEquals(null, ncState.values["target"])

        // Synthetic listen_mode declaring conflicts_with = ["target"] clears preserved target even without "".
        val syntheticManifest = netcatManifest.copy(
            parameters = netcatManifest.parameters.map { param ->
                if (param.id == "listen_mode") {
                    param.copy(conflictsWith = param.conflictsWith + "target")
                } else {
                    param
                }
            }
        )
        val listenOnlyPreset = ToolPreset(
            id = "listen_only",
            title = "Listen Only",
            values = mapOf(
                "listen_mode" to JsonPrimitive(true),
                "port" to JsonPrimitive(4444),
            ),
        )
        var synthState = reducer.initialState(syntheticManifest, ExecutionMode.PROOT, isLowRamDevice = false)
        synthState = reducer.onTextChanged(synthState, "target", "10.0.0.5").state
        synthState = reducer.onApplyPreset(synthState, listenOnlyPreset).state
        assertEquals(null, synthState.values["target"])
        assertEquals(true, synthState.values["listen_mode"])

        // tcpdump: live_capture_root in PROOT blocks interface_name and preserves read_file.
        val tcpdumpManifest = repository.loadManifest("tcpdump")
        val livePreset = tcpdumpManifest.presets.first { it.id == "live_capture_root" }
        var tcpdumpProot = reducer.initialState(tcpdumpManifest, ExecutionMode.PROOT, isLowRamDevice = false)
        tcpdumpProot = reducer.onTextChanged(tcpdumpProot, "read_file", "/work/capture.pcap").state
        val blockedResult = reducer.onApplyPreset(tcpdumpProot, livePreset)
        assertTrue(blockedResult.effects.any { it is FormEffect.ShowRootRequiredSnackbar })
        assertEquals("/work/capture.pcap", blockedResult.state.values["read_file"])
        assertEquals(null, blockedResult.state.values["interface_name"])

        // tcpdump: live_capture_root in ROOT activates interface_name and clears conflicting read_file.
        var tcpdumpRoot = reducer.initialState(tcpdumpManifest, ExecutionMode.ROOT, isLowRamDevice = false)
        tcpdumpRoot = reducer.onTextChanged(tcpdumpRoot, "read_file", "/work/capture.pcap").state
        val rootResult = reducer.onApplyPreset(tcpdumpRoot, livePreset)
        assertTrue(rootResult.effects.isEmpty())
        assertEquals("any", rootResult.state.values["interface_name"])
        assertEquals(null, rootResult.state.values["read_file"])
    }

    @Test
    fun primaryInputsPreservedAndOverriddenAcrossMultipleToolsAndStaleOptionsReset() {
        val repository = CatalogRepository(FileAssetReader(resolveAssetsDir()))

        // ffuf: quick_dir_scan preserves url; vhost_discovery explicitly overrides url + custom_header.
        val ffufManifest = repository.loadManifest("ffuf")
        var ffufState = reducer.initialState(ffufManifest, ExecutionMode.PROOT, isLowRamDevice = false)
        ffufState = reducer.onTextChanged(ffufState, "url", "https://target.lab/FUZZ").state
        ffufState = reducer.onApplyPreset(ffufState, ffufManifest.presets.first { it.id == "quick_dir_scan" }).state
        assertEquals("https://target.lab/FUZZ", ffufState.values["url"])
        assertEquals("20", ffufState.values["threads"])
        ffufState = reducer.onApplyPreset(ffufState, ffufManifest.presets.first { it.id == "vhost_discovery" }).state
        assertEquals("https://example.com", ffufState.values["url"])
        assertEquals("Host: FUZZ.example.com", ffufState.values["custom_header"])

        // hydra: ssh_wordlist_audit preserves target and clears conflicting username_list via username.
        val hydraManifest = repository.loadManifest("hydra")
        var hydraState = reducer.initialState(hydraManifest, ExecutionMode.PROOT, isLowRamDevice = false)
        hydraState = reducer.onTextChanged(hydraState, "target", "10.10.10.20").state
        hydraState = reducer.onTextChanged(hydraState, "username_list", "/work/wordlists/user/users.txt").state
        hydraState = reducer.onApplyPreset(hydraState, hydraManifest.presets.first { it.id == "ssh_wordlist_audit" }).state
        assertEquals("10.10.10.20", hydraState.values["target"])
        assertEquals("labuser", hydraState.values["username"])
        assertEquals(null, hydraState.values["username_list"])

        // aircrack-ng: wep_offline_audit preserves capture_file + wordlist; wpa_wordlist_audit overrides wordlist.
        val aircrackManifest = repository.loadManifest("aircrack-ng")
        var acState = reducer.initialState(aircrackManifest, ExecutionMode.PROOT, isLowRamDevice = false)
        acState = reducer.onTextChanged(acState, "capture_file", "/work/handshakes/lab.cap").state
        acState = reducer.onTextChanged(acState, "wordlist", "/work/wordlists/user/custom.txt").state
        acState = reducer.onApplyPreset(acState, aircrackManifest.presets.first { it.id == "wep_offline_audit" }).state
        assertEquals("/work/handshakes/lab.cap", acState.values["capture_file"])
        assertEquals("/work/wordlists/user/custom.txt", acState.values["wordlist"])
        acState = reducer.onApplyPreset(acState, aircrackManifest.presets.first { it.id == "wpa_wordlist_audit" }).state
        assertEquals("/work/handshakes/lab.cap", acState.values["capture_file"])
        assertEquals(
            "/usr/share/wordlists/ctf-mini-wordlists/dirb-2.22/wordlists/common.txt",
            acState.values["wordlist"],
        )

        // nmap: web_ports_only preserves target; ctf_quick_web preserves target and resets ports.
        var nmapState = reducer.initialState(nmapManifest, ExecutionMode.PROOT, isLowRamDevice = false)
        nmapState = reducer.onTextChanged(nmapState, "target", "10.10.10.10").state
        nmapState = reducer.onApplyPreset(nmapState, nmapManifest.presets.first { it.id == "web_ports_only" }).state
        assertEquals("10.10.10.10", nmapState.values["target"])
        assertEquals("80,443,8080,8443", nmapState.values["ports"])
        nmapState = reducer.onApplyPreset(nmapState, nmapManifest.presets.first { it.id == "ctf_quick_web" }).state
        assertEquals("10.10.10.10", nmapState.values["target"])
        assertEquals(null, nmapState.values["ports"])

        // sslscan: target preserved across quick_tls_audit and certificate_and_sigs.
        val sslscanManifest = repository.loadManifest("sslscan")
        var sslState = reducer.initialState(sslscanManifest, ExecutionMode.PROOT, isLowRamDevice = false)
        sslState = reducer.onTextChanged(sslState, "target", "example.com:8443").state
        sslState = reducer.onApplyPreset(sslState, sslscanManifest.presets.first { it.id == "quick_tls_audit" }).state
        assertEquals("example.com:8443", sslState.values["target"])
        sslState = reducer.onApplyPreset(sslState, sslscanManifest.presets.first { it.id == "certificate_and_sigs" }).state
        assertEquals("example.com:8443", sslState.values["target"])
        assertEquals(true, sslState.values["show_certificate"])
        assertEquals(true, sslState.values["show_sigs"])

        // tcpdump: bpf_filter from pcap_http_ascii does NOT leak into pcap_summary while read_file IS preserved.
        val tcpdumpManifest = repository.loadManifest("tcpdump")
        var tcpState = reducer.initialState(tcpdumpManifest, ExecutionMode.PROOT, isLowRamDevice = false)
        tcpState = reducer.onTextChanged(tcpState, "read_file", "/work/capture.pcap").state
        tcpState = reducer.onApplyPreset(tcpState, tcpdumpManifest.presets.first { it.id == "pcap_http_ascii" }).state
        assertEquals("/work/capture.pcap", tcpState.values["read_file"])
        assertEquals("tcp port 80", tcpState.values["bpf_filter"])
        tcpState = reducer.onApplyPreset(tcpState, tcpdumpManifest.presets.first { it.id == "pcap_summary" }).state
        assertEquals("/work/capture.pcap", tcpState.values["read_file"])
        assertEquals(null, tcpState.values["bpf_filter"])

        // tcpdump (ROOT): switching from live_capture_root to pcap_summary clears interface_name.
        var tcpRootState = reducer.initialState(tcpdumpManifest, ExecutionMode.ROOT, isLowRamDevice = false)
        tcpRootState = reducer.onApplyPreset(tcpRootState, tcpdumpManifest.presets.first { it.id == "live_capture_root" }).state
        assertEquals("any", tcpRootState.values["interface_name"])
        tcpRootState = reducer.onApplyPreset(tcpRootState, tcpdumpManifest.presets.first { it.id == "pcap_summary" }).state
        assertEquals(null, tcpRootState.values["interface_name"])
        assertTrue(tcpRootState.preview is CommandPreview.Invalid)

        // searchsploit: switching between search_service_version and lookup_by_cve clears the other.
        val searchsploitManifest = repository.loadManifest("searchsploit")
        val servicePreset = searchsploitManifest.presets.first { it.id == "search_service_version" }
        val cvePreset = searchsploitManifest.presets.first { it.id == "lookup_by_cve" }
        var ssState = reducer.initialState(searchsploitManifest, ExecutionMode.PROOT, isLowRamDevice = false)
        ssState = reducer.onApplyPreset(ssState, servicePreset).state
        assertEquals("openssh 7", ssState.values["query"])
        assertEquals(null, ssState.values["cve"])
        val servicePreview = ssState.preview as CommandPreview.Ready
        assertTrue("--query" in servicePreview.argv)
        assertFalse("--cve" in servicePreview.argv)

        ssState = reducer.onApplyPreset(ssState, cvePreset).state
        assertEquals(null, ssState.values["query"])
        assertEquals("CVE-2021-44228", ssState.values["cve"])
        val cvePreview = ssState.preview as CommandPreview.Ready
        assertTrue("--cve" in cvePreview.argv)
        assertFalse("--query" in cvePreview.argv)

        ssState = reducer.onApplyPreset(ssState, servicePreset).state
        assertEquals("openssh 7", ssState.values["query"])
        assertEquals(null, ssState.values["cve"])
    }

    @Test
    fun radare2SuppressedQuietParameterUpdatesPreviewAndPreservesPresetTarget() {
        val repository = CatalogRepository(FileAssetReader(resolveAssetsDir()))
        val radare2Manifest = repository.loadManifest("radare2")

        var state = reducer.initialState(radare2Manifest, ExecutionMode.PROOT, isLowRamDevice = false)
        state = reducer.onTextChanged(state, "file_path", "/work/.ephemeral/radare2/crackme").state
        state = reducer.onToggleChanged(state, "quiet", true).state

        val batchPreview = state.preview as CommandPreview.Ready
        assertTrue("-q" in batchPreview.argv)

        // Enabling interactive suppression removes -q from preview without mutating underlying values.
        state = reducer.onSuppressedParametersChanged(state, setOf("quiet")).state
        val interactivePreview = state.preview as CommandPreview.Ready
        assertFalse("-q" in interactivePreview.argv)
        assertEquals(true, state.values["quiet"])
        assertEquals(
            SafeCommandBuilder.buildForInteractiveMode(
                manifest = radare2Manifest,
                values = state.values,
                executionMode = ExecutionMode.PROOT,
                interactiveToggleEnabled = true,
            ),
            interactivePreview.argv,
        )

        // Applying a preset preserves the user's file_path and keeps suppression active.
        val firstPreset = radare2Manifest.presets.first()
        state = reducer.onApplyPreset(state, firstPreset).state
        assertEquals("/work/.ephemeral/radare2/crackme", state.values["file_path"])
        val presetPreview = state.preview as CommandPreview.Ready
        assertFalse("-q" in presetPreview.argv)

        // Disabling suppression restores -q in the live command preview.
        state = reducer.onSuppressedParametersChanged(state, emptySet()).state
        assertEquals(true, state.values["quiet"])
        val restoredPreview = state.preview as CommandPreview.Ready
        assertTrue("-q" in restoredPreview.argv)
    }

    @Test
    fun suppressedParametersAreTreatedAsInactiveForWarningsAndConflicts() {
        val repository = CatalogRepository(FileAssetReader(resolveAssetsDir()))
        val netcatManifest = repository.loadManifest("netcat")

        // Enable listen_mode (conflicts with source_port) and low source_port in PROOT,
        // plus high-impact all_ports check on nmap.
        var ncState = reducer.initialState(netcatManifest, ExecutionMode.PROOT, isLowRamDevice = false)
        ncState = reducer.onToggleChanged(ncState, "listen_mode", true).state
        assertEquals("Listen Mode", ncState.disabledByConflict["source_port"])

        // Suppressing listen_mode clears it as an active conflict blocker for source_port.
        ncState = reducer.onSuppressedParametersChanged(ncState, setOf("listen_mode")).state
        assertEquals(null, ncState.disabledByConflict["source_port"])

        val radare2Manifest = repository.loadManifest("radare2")
        var r2State = reducer.initialState(radare2Manifest, ExecutionMode.PROOT, isLowRamDevice = true)
        r2State = reducer.onTextChanged(r2State, "file_path", "/work/sample.elf").state
        r2State = reducer.onToggleChanged(r2State, "auto_analyze", true).state
        assertTrue("auto_analyze" in r2State.activeHighImpactWarnings)

        // Suppressing a high-impact parameter removes its active warning metadata.
        r2State = reducer.onSuppressedParametersChanged(r2State, setOf("auto_analyze")).state
        assertFalse("auto_analyze" in r2State.activeHighImpactWarnings)
    }

    @Test
    fun netcatInteractiveModeSuppressesTimeoutPreservesValueAndResolvesNote() {
        val repository = CatalogRepository(FileAssetReader(resolveAssetsDir()))
        val netcatManifest = repository.loadManifest("netcat")

        var state = reducer.initialState(netcatManifest, ExecutionMode.PROOT, isLowRamDevice = false)
        state = reducer.onTextChanged(state, "target", "10.10.10.10").state
        state = reducer.onTextChanged(state, "port", "4444").state
        state = reducer.onTextChanged(state, "timeout", "3").state
        assertEquals("3", state.values["timeout"])

        val standardPreview = state.preview as CommandPreview.Ready
        assertTrue("-w" in standardPreview.argv && "3" in standardPreview.argv)

        // Interactive mode suppresses timeout, removes -w 3 from preview, preserves "3" in state.values.
        val interactiveDecision = InteractiveExecutionPolicy.evaluate(
            manifest = netcatManifest,
            formValues = state.values,
            interactiveToggleEnabled = true,
        )
        assertEquals(setOf("timeout"), interactiveDecision.suppressedParameterIds)
        assertEquals(
            InteractiveExecutionPolicy.NETCAT_TIMEOUT_CARD_SUPPRESSION_NOTE,
            interactiveDecision.suppressionNote,
        )
        assertEquals(
            InteractiveExecutionPolicy.NETCAT_TIMEOUT_SUPPRESSION_NOTE,
            interactiveDecision.suppressedParameterNotes["timeout"],
        )
        assertEquals(
            InteractiveExecutionPolicy.NETCAT_TIMEOUT_SUPPRESSION_NOTE,
            resolveSuppressedParameterNote(
                parameterId = "timeout",
                suppressedParameterNotes = interactiveDecision.suppressedParameterNotes,
                fallback = "Fallback",
            ),
        )
        assertEquals(
            "Fallback",
            resolveSuppressedParameterNote(
                parameterId = "other",
                suppressedParameterNotes = interactiveDecision.suppressedParameterNotes,
                fallback = "Fallback",
            ),
        )

        state = reducer.onSuppressedParametersChanged(state, interactiveDecision.suppressedParameterIds).state
        val interactivePreview = state.preview as CommandPreview.Ready
        assertFalse("-w" in interactivePreview.argv)
        assertEquals("3", state.values["timeout"])

        // Toggling zero_io ON while interactiveToggleEnabled = true disables interactive mode and restores -w 3.
        val withZeroIo = reducer.onToggleChanged(state, "zero_io", true).state
        val zeroIoDecision = InteractiveExecutionPolicy.evaluate(
            manifest = netcatManifest,
            formValues = withZeroIo.values,
            interactiveToggleEnabled = true,
        )
        assertFalse(zeroIoDecision.canEnableInteractiveMode)
        assertFalse(zeroIoDecision.useInteractivePty)
        assertTrue(zeroIoDecision.suppressedParameterIds.isEmpty())
        val zeroIoSynced = reducer.onSuppressedParametersChanged(withZeroIo, zeroIoDecision.suppressedParameterIds).state
        val zeroIoPreview = zeroIoSynced.preview as CommandPreview.Ready
        assertTrue("-w" in zeroIoPreview.argv && "3" in zeroIoPreview.argv)

        // Disabling interactive mode restores -w 3 immediately in the live command preview.
        state = reducer.onSuppressedParametersChanged(state, emptySet()).state
        val restoredPreview = state.preview as CommandPreview.Ready
        assertTrue("-w" in restoredPreview.argv && "3" in restoredPreview.argv)
        assertEquals("3", state.values["timeout"])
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
