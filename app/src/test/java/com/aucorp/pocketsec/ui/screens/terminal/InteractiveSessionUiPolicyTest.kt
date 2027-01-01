package com.aucorp.pocketsec.ui.screens.terminal

import com.aucorp.pocketsec.core.ExecutionConfig
import com.aucorp.pocketsec.core.ExecutionMode
import com.aucorp.pocketsec.core.execution.ExecutionBackend
import com.aucorp.pocketsec.core.execution.ExecutionEvent
import com.aucorp.pocketsec.core.execution.InteractiveSessionUiState
import com.aucorp.pocketsec.core.execution.InteractiveToolSessionManager
import com.aucorp.pocketsec.core.execution.OutputArchiver
import com.aucorp.pocketsec.core.execution.ProcessInvocation
import com.aucorp.pocketsec.core.execution.PtyProcessBridge
import com.aucorp.pocketsec.core.execution.PtyProcessHandle
import com.aucorp.pocketsec.core.execution.RingBufferLogStore
import com.aucorp.pocketsec.core.execution.TerminalReadiness
import com.aucorp.pocketsec.data.AssetReader
import com.aucorp.pocketsec.data.CatalogRepository
import com.aucorp.pocketsec.domain.InteractiveExecutionPolicy
import com.aucorp.pocketsec.domain.SafeCommandBuilder
import com.aucorp.pocketsec.domain.model.InteractiveQuickCommand
import androidx.compose.ui.text.TextRange
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.emptyFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.nio.file.Files
import java.util.concurrent.CountDownLatch
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

class InteractiveSessionUiPolicyTest {

    @Test
    fun shouldLaunchInteractiveSessionMatchesOnlyInteractiveToolsInCatalog() {
        val repository = CatalogRepository(FileAssetReader(resolveAssetsDir()))
        val manifests = repository.loadAllManifests()
        assertTrue(manifests.size >= 22)

        val interactiveIds = manifests
            .filter { InteractiveSessionUiPolicy.shouldLaunchInteractiveSession(it) }
            .map { it.id }
            .toSet()
        assertEquals(setOf("ssh", "penelope"), interactiveIds)

        for (manifest in manifests.filter { it.id !in setOf("ssh", "penelope") }) {
            assertFalse(
                "Expected ${manifest.id} to stay in STANDARD mode",
                InteractiveSessionUiPolicy.shouldLaunchInteractiveSession(manifest),
            )
        }
    }

    @Test
    fun interactiveBadgeShownStrictlyForInteractiveCapableTools() {
        val repository = CatalogRepository(FileAssetReader(resolveAssetsDir()))
        val manifests = repository.loadAllManifests()

        val badgedIds = manifests
            .filter { InteractiveSessionUiPolicy.shouldShowInteractiveBadge(it) }
            .map { it.id }
            .toSet()
        assertEquals(
            setOf(
                "ssh",
                "netcat",
                "radare2",
                "searchsploit",
                "nmap",
                "sqlmap",
                "mariadb",
                "smbclient",
                "sqlite3",
                "psql",
                "sftp",
                "redis-cli",
                "socat",
                "penelope",
                "nuclei",
            ),
            badgedIds,
        )

        assertFalse(InteractiveSessionUiPolicy.shouldShowInteractiveBadge(repository.loadManifest("curl")))
        assertFalse(InteractiveSessionUiPolicy.shouldShowInteractiveBadge(repository.loadManifest("dig")))
        assertFalse(
            InteractiveSessionUiPolicy.shouldShowInteractiveBadge(
                repository.loadManifest("ctf-mini-wordlists")
            )
        )
    }

    @Test
    fun openTerminalGateAllowsOnlyMatchingRunningReadySessions() {
        val notApplicable = InteractiveSessionUiState(
            toolId = "ssh",
            isRunning = false,
            readiness = TerminalReadiness.NOT_APPLICABLE,
        )
        val connecting = InteractiveSessionUiState(
            toolId = "ssh",
            isRunning = true,
            readiness = TerminalReadiness.CONNECTING,
        )
        val ready = InteractiveSessionUiState(
            toolId = "ssh",
            isRunning = true,
            readiness = TerminalReadiness.READY,
        )
        val readyButStopped = InteractiveSessionUiState(
            toolId = "ssh",
            isRunning = false,
            readiness = TerminalReadiness.READY,
            exitCode = 0,
        )
        val endedWithError = InteractiveSessionUiState(
            toolId = "ssh",
            isRunning = false,
            readiness = TerminalReadiness.ENDED,
            exitCode = 255,
            errorMessage = "Connection refused",
        )

        assertFalse(InteractiveSessionUiPolicy.canOpenInteractiveTerminal(notApplicable, "ssh"))
        assertFalse(InteractiveSessionUiPolicy.canOpenInteractiveTerminal(connecting, "ssh"))
        assertTrue(InteractiveSessionUiPolicy.canOpenInteractiveTerminal(ready, "ssh"))
        assertFalse(InteractiveSessionUiPolicy.canOpenInteractiveTerminal(ready, "netcat"))
        assertFalse(InteractiveSessionUiPolicy.canOpenInteractiveTerminal(readyButStopped, "ssh"))
        assertFalse(InteractiveSessionUiPolicy.canOpenInteractiveTerminal(endedWithError, "ssh"))

        // Visibility: hidden for standard mode with no session, shown when interactive toggle on or ended session exists.
        assertFalse(InteractiveSessionUiPolicy.shouldShowOpenTerminalButton(false, notApplicable, "nmap"))
        assertTrue(InteractiveSessionUiPolicy.shouldShowOpenTerminalButton(true, notApplicable, "netcat"))
        assertTrue(InteractiveSessionUiPolicy.shouldShowOpenTerminalButton(false, endedWithError, "ssh"))
    }

    @Test
    fun statusLabelMappingCoversConnectingReadyAndExitedStates() {
        assertEquals(
            null,
            InteractiveSessionUiPolicy.formatStatusLabel(
                InteractiveSessionUiState(readiness = TerminalReadiness.NOT_APPLICABLE)
            ),
        )
        assertEquals(
            "Connecting…",
            InteractiveSessionUiPolicy.formatStatusLabel(
                InteractiveSessionUiState(isRunning = true, readiness = TerminalReadiness.CONNECTING)
            ),
        )
        assertEquals(
            "Terminal ready",
            InteractiveSessionUiPolicy.formatStatusLabel(
                InteractiveSessionUiState(isRunning = true, readiness = TerminalReadiness.READY)
            ),
        )
        assertEquals(
            "Exited (139)",
            InteractiveSessionUiPolicy.formatStatusLabel(
                InteractiveSessionUiState(isRunning = false, readiness = TerminalReadiness.ENDED, exitCode = 139)
            ),
        )
        assertEquals(
            "Exited",
            InteractiveSessionUiPolicy.formatStatusLabel(
                InteractiveSessionUiState(isRunning = false, readiness = TerminalReadiness.ENDED, exitCode = null)
            ),
        )
    }

    @Test
    fun hybridLaunchPolicyHandlesNetcatZeroIoAndRadare2QuietSuppression() {
        val repository = CatalogRepository(FileAssetReader(resolveAssetsDir()))
        val netcat = repository.loadManifest("netcat")
        val radare2 = repository.loadManifest("radare2")

        // netcat with -z enabled disables interactive mode and stays standard.
        val ncZeroIo = InteractiveSessionUiPolicy.resolveExecutionDecision(
            manifest = netcat,
            formValues = mapOf("zero_io" to true, "target" to "10.10.10.10", "port" to "80", "timeout" to "3"),
            interactiveToggleEnabled = true,
        )
        assertFalse(ncZeroIo.canEnableInteractiveMode)
        assertFalse(ncZeroIo.useInteractivePty)
        assertEquals(InteractiveExecutionPolicy.NETCAT_ZERO_IO_DISABLED_REASON, ncZeroIo.disabledReason)
        assertTrue(ncZeroIo.suppressedParameterIds.isEmpty())
        val ncZeroIoArgv = SafeCommandBuilder.buildForInteractiveMode(
            manifest = netcat,
            values = mapOf("zero_io" to true, "target" to "10.10.10.10", "port" to "80", "timeout" to "3"),
            executionMode = ExecutionMode.PROOT,
            interactiveToggleEnabled = true,
        )
        assertTrue("-w" in ncZeroIoArgv && "3" in ncZeroIoArgv)

        // netcat without -z and toggle on uses interactive PTY and suppresses timeout with note.
        val ncInteractive = InteractiveSessionUiPolicy.resolveExecutionDecision(
            manifest = netcat,
            formValues = mapOf("zero_io" to false, "target" to "10.10.10.10", "port" to "4444", "timeout" to "3"),
            interactiveToggleEnabled = true,
        )
        assertTrue(ncInteractive.canEnableInteractiveMode)
        assertTrue(ncInteractive.useInteractivePty)
        assertEquals(setOf("timeout"), ncInteractive.suppressedParameterIds)
        assertEquals(
            InteractiveExecutionPolicy.NETCAT_TIMEOUT_CARD_SUPPRESSION_NOTE,
            ncInteractive.suppressionNote,
        )
        assertEquals(
            InteractiveExecutionPolicy.NETCAT_TIMEOUT_SUPPRESSION_NOTE,
            ncInteractive.suppressedParameterNotes["timeout"],
        )

        // radare2 toggle off keeps -q and stays standard.
        val r2Standard = InteractiveSessionUiPolicy.resolveExecutionDecision(
            manifest = radare2,
            formValues = mapOf("file_path" to "/work/sample", "quiet" to true),
            interactiveToggleEnabled = false,
        )
        assertFalse(r2Standard.useInteractivePty)
        assertTrue(r2Standard.suppressedParameterIds.isEmpty())
        val r2StandardArgv = SafeCommandBuilder.buildForInteractiveMode(
            manifest = radare2,
            values = mapOf("file_path" to "/work/sample", "quiet" to true),
            executionMode = ExecutionMode.PROOT,
            interactiveToggleEnabled = false,
        )
        assertTrue("-q" in r2StandardArgv)

        // radare2 toggle on suppresses -q and uses interactive PTY.
        val r2Interactive = InteractiveSessionUiPolicy.resolveExecutionDecision(
            manifest = radare2,
            formValues = mapOf("file_path" to "/work/sample", "quiet" to true),
            interactiveToggleEnabled = true,
        )
        assertTrue(r2Interactive.useInteractivePty)
        assertTrue("quiet" in r2Interactive.suppressedParameterIds)
        val r2InteractiveArgv = SafeCommandBuilder.buildForInteractiveMode(
            manifest = radare2,
            values = mapOf("file_path" to "/work/sample", "quiet" to true),
            executionMode = ExecutionMode.PROOT,
            interactiveToggleEnabled = true,
        )
        assertFalse("-q" in r2InteractiveArgv)

        // mariadb interactive mode suppresses -e (query) with both card & field notes.
        val mariadb = repository.loadManifest("mariadb")
        val mariaInteractive = InteractiveSessionUiPolicy.resolveExecutionDecision(
            manifest = mariadb,
            formValues = mapOf("host" to "10.10.10.10", "user" to "root", "query" to "SHOW DATABASES"),
            interactiveToggleEnabled = true,
        )
        assertTrue(mariaInteractive.canEnableInteractiveMode)
        assertTrue(mariaInteractive.useInteractivePty)
        assertEquals(setOf("query"), mariaInteractive.suppressedParameterIds)
        assertEquals(
            InteractiveExecutionPolicy.MARIADB_QUERY_CARD_SUPPRESSION_NOTE,
            mariaInteractive.suppressionNote,
        )
        assertEquals(
            InteractiveExecutionPolicy.MARIADB_QUERY_SUPPRESSION_NOTE,
            mariaInteractive.suppressedParameterNotes["query"],
        )

        // smbclient interactive mode uses PTY and surfaces the share-session note.
        val smbclient = repository.loadManifest("smbclient")
        val smbInteractive = InteractiveSessionUiPolicy.resolveExecutionDecision(
            manifest = smbclient,
            formValues = mapOf("list_host" to "10.10.10.10", "no_pass" to true),
            interactiveToggleEnabled = true,
        )
        assertTrue(smbInteractive.canEnableInteractiveMode)
        assertTrue(smbInteractive.useInteractivePty)
        assertEquals(
            InteractiveExecutionPolicy.SMBCLIENT_INTERACTIVE_NOTE,
            smbInteractive.suppressionNote,
        )
    }

    @Test
    fun hybridReturnFromDetachedOrEndedSessionRestoresInteractiveState() {
        val repository = CatalogRepository(FileAssetReader(resolveAssetsDir()))
        val netcat = repository.loadManifest("netcat")
        val radare2 = repository.loadManifest("radare2")
        val ssh = repository.loadManifest("ssh")

        // Fresh open without any matching session keeps hybrid toggle and lastRun false.
        val emptyState = InteractiveSessionUiState()
        assertFalse(InteractiveSessionUiPolicy.initialInteractiveToggleEnabled(netcat, emptyState))
        assertFalse(InteractiveSessionUiPolicy.initialLastRunWasInteractive(netcat, emptyState))
        assertFalse(InteractiveSessionUiPolicy.initialInteractiveToggleEnabled(radare2, emptyState))
        assertFalse(InteractiveSessionUiPolicy.initialLastRunWasInteractive(radare2, emptyState))
        assertFalse(InteractiveSessionUiPolicy.initialInteractiveToggleEnabled(ssh, emptyState))
        assertTrue(InteractiveSessionUiPolicy.initialLastRunWasInteractive(ssh, emptyState))

        // Active running matching session (e.g., after Detach/Back) restores both flags to true.
        val activeNetcat = InteractiveSessionUiState(
            toolId = "netcat",
            isRunning = true,
            readiness = TerminalReadiness.READY,
        )
        assertTrue(InteractiveSessionUiPolicy.initialInteractiveToggleEnabled(netcat, activeNetcat))
        assertTrue(InteractiveSessionUiPolicy.initialLastRunWasInteractive(netcat, activeNetcat))
        assertFalse(InteractiveSessionUiPolicy.initialInteractiveToggleEnabled(radare2, activeNetcat))
        assertFalse(InteractiveSessionUiPolicy.initialLastRunWasInteractive(radare2, activeNetcat))

        // Ended matching session preserves toggle + interactive output/status/Save Log binding.
        val endedRadare2 = InteractiveSessionUiState(
            toolId = "radare2",
            isRunning = false,
            readiness = TerminalReadiness.ENDED,
            exitCode = 0,
        )
        assertTrue(InteractiveSessionUiPolicy.initialInteractiveToggleEnabled(radare2, endedRadare2))
        assertTrue(InteractiveSessionUiPolicy.initialLastRunWasInteractive(radare2, endedRadare2))
        assertFalse(InteractiveSessionUiPolicy.initialInteractiveToggleEnabled(netcat, endedRadare2))
        assertFalse(InteractiveSessionUiPolicy.initialLastRunWasInteractive(netcat, endedRadare2))
    }

    @Test
    fun resolveInteractiveBackActionDependsOnRunningState() {
        assertEquals(
            InteractiveBackAction.SHOW_TERMINATE_CONFIRM,
            InteractiveSessionUiPolicy.resolveInteractiveBackAction(isRunning = true),
        )
        assertEquals(
            InteractiveBackAction.EXIT_IMMEDIATELY,
            InteractiveSessionUiPolicy.resolveInteractiveBackAction(isRunning = false),
        )
    }

    @Test
    fun isSecretInputMaskedCoversAllCombinations(): Unit {
        assertFalse(InteractiveSessionUiPolicy.isSecretInputMasked(isEchoDisabled = false, manualMaskEnabled = false))
        assertTrue(InteractiveSessionUiPolicy.isSecretInputMasked(isEchoDisabled = true, manualMaskEnabled = false))
        assertTrue(InteractiveSessionUiPolicy.isSecretInputMasked(isEchoDisabled = false, manualMaskEnabled = true))
        assertTrue(InteractiveSessionUiPolicy.isSecretInputMasked(isEchoDisabled = true, manualMaskEnabled = true))
        assertTrue(
            InteractiveSessionUiPolicy.isSecretInputMasked(
                isEchoDisabled = false,
                manualMaskEnabled = false,
                isPasswordPromptActive = true,
            )
        )
        assertFalse(
            InteractiveSessionUiPolicy.isSecretInputMasked(
                isEchoDisabled = false,
                manualMaskEnabled = false,
                isPasswordPromptActive = false,
            )
        )
    }

    @Test
    fun f12ControlKeyShownStrictlyForPenelopeAndGatedByState(): Unit {
        assertTrue(InteractiveSessionUiPolicy.shouldShowF12ControlKey("penelope"))
        assertFalse(InteractiveSessionUiPolicy.shouldShowF12ControlKey("ssh"))
        assertFalse(InteractiveSessionUiPolicy.shouldShowF12ControlKey("netcat"))
        assertFalse(InteractiveSessionUiPolicy.shouldShowF12ControlKey("socat"))
        assertFalse(InteractiveSessionUiPolicy.shouldShowF12ControlKey(null))

        assertTrue(InteractiveSessionUiPolicy.isF12ControlKeyEnabled(isRunning = true, effectiveMasked = false))
        assertFalse(InteractiveSessionUiPolicy.isF12ControlKeyEnabled(isRunning = false, effectiveMasked = false))
        assertFalse(InteractiveSessionUiPolicy.isF12ControlKeyEnabled(isRunning = true, effectiveMasked = true))
        assertFalse(InteractiveSessionUiPolicy.isF12ControlKeyEnabled(isRunning = false, effectiveMasked = true))
    }

    @Test
    fun isAnyExecutionActiveCoversAllBooleanCombinations() {
        assertFalse(
            InteractiveSessionUiPolicy.isAnyExecutionActive(
                isInteractiveRunning = false,
                isStandardJobActive = false,
            )
        )
        assertTrue(
            InteractiveSessionUiPolicy.isAnyExecutionActive(
                isInteractiveRunning = true,
                isStandardJobActive = false,
            )
        )
        assertTrue(
            InteractiveSessionUiPolicy.isAnyExecutionActive(
                isInteractiveRunning = false,
                isStandardJobActive = true,
            )
        )
        assertTrue(
            InteractiveSessionUiPolicy.isAnyExecutionActive(
                isInteractiveRunning = true,
                isStandardJobActive = true,
            )
        )
    }

    @Test
    fun terminalAutoScrollPolicyHandlesBottomThresholdScrolledUpEmptyAndPreviewKeys() {
        // Empty output stays pinned and hides the Jump-to-Bottom pill.
        assertTrue(TerminalAutoScrollPolicy.isNearBottom(lastVisibleIndex = null, totalItemCount = 0))
        assertTrue(TerminalAutoScrollPolicy.isNearBottom(lastVisibleIndex = 0, totalItemCount = 0))
        assertFalse(TerminalAutoScrollPolicy.shouldShowJumpToBottom(isPinnedToBottom = true, totalItemCount = 0))
        assertFalse(TerminalAutoScrollPolicy.shouldShowJumpToBottom(isPinnedToBottom = false, totalItemCount = 0))

        // At bottom and within threshold (3) stay pinned and hide pill.
        assertTrue(TerminalAutoScrollPolicy.isNearBottom(lastVisibleIndex = 99, totalItemCount = 100))
        assertTrue(TerminalAutoScrollPolicy.isNearBottom(lastVisibleIndex = 96, totalItemCount = 100))
        assertFalse(TerminalAutoScrollPolicy.shouldShowJumpToBottom(isPinnedToBottom = true, totalItemCount = 100))

        // Scrolled up beyond threshold pauses auto-scroll and shows Jump-to-Bottom pill.
        assertFalse(TerminalAutoScrollPolicy.isNearBottom(lastVisibleIndex = 95, totalItemCount = 100))
        assertFalse(TerminalAutoScrollPolicy.isNearBottom(lastVisibleIndex = 0, totalItemCount = 100))
        assertTrue(TerminalAutoScrollPolicy.shouldShowJumpToBottom(isPinnedToBottom = false, totalItemCount = 100))

        // Small list where all items fit stays pinned.
        assertTrue(TerminalAutoScrollPolicy.isNearBottom(lastVisibleIndex = 0, totalItemCount = 2))

        // Saved log preview line keys are unique across 1,500 lines.
        val keys = (0 until 1500).map { TerminalAutoScrollPolicy.savedLogPreviewLineKey(it) }
        assertEquals(1500, keys.toSet().size)
    }

    @Test
    fun resolveAutoScrollIgnoresBurstGrowthAndTracksUserScroll() {
        // 64-line burst arrives while user is not scrolling: total jumps from 100 -> 164 while
        // lastVisibleIndex is still 99. autoScrollEnabled MUST stay true.
        val afterBurst = TerminalAutoScrollPolicy.resolveAutoScrollOnScrollEvent(
            isScrollInProgress = false,
            wasUserScrolling = false,
            isProgrammaticScroll = false,
            lastVisibleIndex = 99,
            totalItemCount = 164,
            currentAutoScrollEnabled = true,
        )
        assertTrue(afterBurst.autoScrollEnabled)
        assertFalse(afterBurst.wasUserScrolling)

        // Programmatic scroll also preserves currentAutoScrollEnabled without marking user scroll.
        val duringProgrammatic = TerminalAutoScrollPolicy.resolveAutoScrollOnScrollEvent(
            isScrollInProgress = true,
            wasUserScrolling = false,
            isProgrammaticScroll = true,
            lastVisibleIndex = 120,
            totalItemCount = 164,
            currentAutoScrollEnabled = true,
        )
        assertTrue(duringProgrammatic.autoScrollEnabled)
        assertFalse(duringProgrammatic.wasUserScrolling)

        // User scrolls away from bottom: flips autoScrollEnabled to false and tracks user scroll.
        val userScrollUp = TerminalAutoScrollPolicy.resolveAutoScrollOnScrollEvent(
            isScrollInProgress = true,
            wasUserScrolling = false,
            isProgrammaticScroll = false,
            lastVisibleIndex = 80,
            totalItemCount = 164,
            currentAutoScrollEnabled = true,
        )
        assertFalse(userScrollUp.autoScrollEnabled)
        assertTrue(userScrollUp.wasUserScrolling)

        // User stops scrolling while still away from bottom: stays false.
        val userStoppedUp = TerminalAutoScrollPolicy.resolveAutoScrollOnScrollEvent(
            isScrollInProgress = false,
            wasUserScrolling = userScrollUp.wasUserScrolling,
            isProgrammaticScroll = false,
            lastVisibleIndex = 80,
            totalItemCount = 164,
            currentAutoScrollEnabled = userScrollUp.autoScrollEnabled,
        )
        assertFalse(userStoppedUp.autoScrollEnabled)
        assertFalse(userStoppedUp.wasUserScrolling)

        // User scrolls back near bottom: flips autoScrollEnabled back to true.
        val userScrollDown = TerminalAutoScrollPolicy.resolveAutoScrollOnScrollEvent(
            isScrollInProgress = true,
            wasUserScrolling = false,
            isProgrammaticScroll = false,
            lastVisibleIndex = 162,
            totalItemCount = 164,
            currentAutoScrollEnabled = false,
        )
        assertTrue(userScrollDown.autoScrollEnabled)
        assertTrue(userScrollDown.wasUserScrolling)

        // Clearing output resets autoScrollEnabled back to true.
        val afterClear = TerminalAutoScrollPolicy.resolveAutoScrollOnScrollEvent(
            isScrollInProgress = false,
            wasUserScrolling = false,
            isProgrammaticScroll = false,
            lastVisibleIndex = null,
            totalItemCount = 0,
            currentAutoScrollEnabled = false,
        )
        assertTrue(afterClear.autoScrollEnabled)
        assertFalse(afterClear.wasUserScrolling)
    }

    @Test
    fun interactiveQuickCommandsEnforceSecretPromptAndAutoSendPolicies() {
        val autoCmd = InteractiveQuickCommand(label = "Functions", command = "afl", autoSend = true)
        val templateCmd = InteractiveQuickCommand(label = "Seek", command = "s ", autoSend = false)

        // Toggle visibility: hidden when empty, shown when non-empty.
        assertFalse(InteractiveQuickCommandsPolicy.shouldShowQuickToggle(emptyList()))
        assertTrue(InteractiveQuickCommandsPolicy.shouldShowQuickToggle(listOf(autoCmd, templateCmd)))

        // Chips strictly disabled when not running OR when echo is disabled (password prompt).
        assertFalse(InteractiveQuickCommandsPolicy.areQuickChipsEnabled(isRunning = false, isEchoDisabled = false))
        assertFalse(InteractiveQuickCommandsPolicy.areQuickChipsEnabled(isRunning = true, isEchoDisabled = true))
        assertFalse(InteractiveQuickCommandsPolicy.areQuickChipsEnabled(isRunning = false, isEchoDisabled = true))
        assertTrue(InteractiveQuickCommandsPolicy.areQuickChipsEnabled(isRunning = true, isEchoDisabled = false))

        assertEquals(
            InteractiveQuickCommandsPolicy.ClickAction.Ignored,
            InteractiveQuickCommandsPolicy.resolveClick(autoCmd, isRunning = true, isEchoDisabled = true),
        )
        assertEquals(
            InteractiveQuickCommandsPolicy.ClickAction.Ignored,
            InteractiveQuickCommandsPolicy.resolveClick(templateCmd, isRunning = false, isEchoDisabled = false),
        )

        // Manual secret-mask Lock toggle (effectiveMasked == true) also disables Quick chips.
        val manuallyMasked = InteractiveSessionUiPolicy.isSecretInputMasked(
            isEchoDisabled = false,
            manualMaskEnabled = true,
        )
        assertFalse(InteractiveQuickCommandsPolicy.areQuickChipsEnabled(isRunning = true, isEchoDisabled = manuallyMasked))
        assertEquals(
            InteractiveQuickCommandsPolicy.ClickAction.Ignored,
            InteractiveQuickCommandsPolicy.resolveClick(autoCmd, isRunning = true, isEchoDisabled = manuallyMasked),
        )

        // autoSend == true dispatches Send directly.
        assertEquals(
            InteractiveQuickCommandsPolicy.ClickAction.Send("afl"),
            InteractiveQuickCommandsPolicy.resolveClick(autoCmd, isRunning = true, isEchoDisabled = false),
        )

        // autoSend == false prefills TextFieldValue with cursor at exact end without sending.
        val prefill = InteractiveQuickCommandsPolicy.resolveClick(
            templateCmd,
            isRunning = true,
            isEchoDisabled = false,
        )
        assertTrue(prefill is InteractiveQuickCommandsPolicy.ClickAction.Prefill)
        val tfv = (prefill as InteractiveQuickCommandsPolicy.ClickAction.Prefill).textFieldValue
        assertEquals("s ", tfv.text)
        assertEquals(TextRange(2), tfv.selection)
        assertEquals("Seek …", InteractiveQuickCommandsPolicy.formatChipLabel(templateCmd))
        assertEquals("Functions", InteractiveQuickCommandsPolicy.formatChipLabel(autoCmd))
    }

    @Test
    fun confirmExitTerminatesActiveSessionWhileStayKeepsItRunning(): Unit = runBlocking {
        val managerScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val tempDir = Files.createTempDirectory("pocketsec-ui-pty-test").toFile()
        val fakeHandle = BlockingFakePtyHandle()
        val fakeBridge = object : PtyProcessBridge {
            override fun spawn(
                executablePath: String,
                argv: List<String>,
                environment: Map<String, String>,
                workingDirectory: File?,
                rows: Int,
                cols: Int,
            ): PtyProcessHandle = fakeHandle
        }
        val fakeBackend = object : ExecutionBackend {
            override val mode: ExecutionMode = ExecutionMode.PROOT
            override fun isAvailable(): Boolean = true
            override fun buildInvocation(
                command: List<String>,
                config: ExecutionConfig,
            ): ProcessInvocation = ProcessInvocation(command = command, workingDirectory = tempDir)
            override fun execute(
                command: List<String>,
                config: ExecutionConfig,
                logStore: RingBufferLogStore?,
            ): Flow<ExecutionEvent> = emptyFlow()
            override fun cancelAll() = Unit
        }

        try {
            val manager = InteractiveToolSessionManager(
                scope = managerScope,
                backendProvider = { fakeBackend },
                rootfsDir = tempDir,
                outputArchiver = OutputArchiver(tempDir),
                ptyBridge = fakeBridge,
                ioDispatcher = Dispatchers.IO,
                flushIntervalMs = 20L,
                terminateGraceMs = 50L,
            )
            val repository = CatalogRepository(FileAssetReader(resolveAssetsDir()))
            val sshManifest = repository.loadManifest("ssh")

            manager.start(
                manifest = sshManifest,
                argv = listOf("ssh", "user@10.10.10.10"),
                displayCommand = "ssh user@10.10.10.10",
            )
            withTimeout(5_000L) {
                manager.state.first { it.isRunning }
            }

            // Running session requires confirmation; choosing "Stay" leaves it active.
            assertTrue(manager.state.value.isRunning)
            assertEquals(
                InteractiveBackAction.SHOW_TERMINATE_CONFIRM,
                InteractiveSessionUiPolicy.resolveInteractiveBackAction(manager.state.value.isRunning),
            )
            assertEquals(0, fakeHandle.sigTermCount.get())

            // Confirming "Terminate & Exit" shuts down the session cleanly.
            manager.terminate()
            withTimeout(5_000L) {
                manager.state.first { !it.isRunning }
            }

            assertFalse(manager.state.value.isRunning)
            assertTrue(fakeHandle.sigTermCount.get() >= 1)
            assertTrue(fakeHandle.closed.get())
            assertEquals(
                InteractiveBackAction.EXIT_IMMEDIATELY,
                InteractiveSessionUiPolicy.resolveInteractiveBackAction(manager.state.value.isRunning),
            )
        } finally {
            fakeHandle.release()
            managerScope.cancel()
            tempDir.deleteRecursively()
        }
    }

    @Test
    fun inlineRunStreamsOutputEnablesOpenTerminalAndAttachesToSameSession(): Unit = runBlocking {
        val managerScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val tempDir = Files.createTempDirectory("pocketsec-ui-inline-pty-test").toFile()
        val fakeHandle = ScriptedFakePtyHandle(
            initialOutput = "user@10.10.10.10's password: \n",
            exitCodeOnClose = 0,
        )
        val fakeBridge = object : PtyProcessBridge {
            override fun spawn(
                executablePath: String,
                argv: List<String>,
                environment: Map<String, String>,
                workingDirectory: File?,
                rows: Int,
                cols: Int,
            ): PtyProcessHandle = fakeHandle
        }
        val fakeBackend = object : ExecutionBackend {
            override val mode: ExecutionMode = ExecutionMode.PROOT
            override fun isAvailable(): Boolean = true
            override fun buildInvocation(
                command: List<String>,
                config: ExecutionConfig,
            ): ProcessInvocation = ProcessInvocation(command = command, workingDirectory = tempDir)
            override fun execute(
                command: List<String>,
                config: ExecutionConfig,
                logStore: RingBufferLogStore?,
            ): Flow<ExecutionEvent> = emptyFlow()
            override fun cancelAll() = Unit
        }

        try {
            val manager = InteractiveToolSessionManager(
                scope = managerScope,
                backendProvider = { fakeBackend },
                rootfsDir = tempDir,
                outputArchiver = OutputArchiver(tempDir),
                ptyBridge = fakeBridge,
                ioDispatcher = Dispatchers.IO,
                flushIntervalMs = 20L,
                terminateGraceMs = 50L,
            )
            val repository = CatalogRepository(FileAssetReader(resolveAssetsDir()))
            val sshManifest = repository.loadManifest("ssh")

            // Before Run, Open Terminal is disabled for ssh.
            assertFalse(InteractiveSessionUiPolicy.canOpenInteractiveTerminal(manager.state.value, "ssh"))

            // Inline Run starts session and streams directly into state.value.lines.
            manager.start(
                manifest = sshManifest,
                argv = listOf("ssh", "user@10.10.10.10"),
                displayCommand = "ssh user@10.10.10.10",
            )
            val runningState = withTimeout(5_000L) {
                manager.state.first { state ->
                    state.isRunning && state.lines.any { it.text.contains("password:") }
                }
            }

            assertTrue(InteractiveSessionUiPolicy.canOpenInteractiveTerminal(runningState, "ssh"))
            assertFalse(InteractiveSessionUiPolicy.canOpenInteractiveTerminal(runningState, "nmap"))
            assertTrue(InteractiveSessionUiPolicy.canSaveInteractiveLog(runningState, "ssh"))
            assertFalse(InteractiveSessionUiPolicy.canSaveInteractiveLog(runningState, "nmap"))

            // Opening full-screen terminal attaches to the EXACT same sessionId with prior lines preserved.
            val attachedSessionId = manager.state.value.sessionId
            assertEquals(runningState.sessionId, attachedSessionId)
            assertTrue(manager.state.value.lines.any { it.text.contains("password:") })

            // Leaving ToolDetailScreen while running requires terminate confirmation.
            assertEquals(
                InteractiveBackAction.SHOW_TERMINATE_CONFIRM,
                InteractiveSessionUiPolicy.resolveInteractiveBackAction(manager.state.value.isRunning),
            )

            manager.terminate()
            withTimeout(5_000L) {
                manager.state.first { !it.isRunning }
            }
        } finally {
            fakeHandle.release()
            managerScope.cancel()
            tempDir.deleteRecursively()
        }
    }

    @Test
    fun crashExitWithZeroStdoutKeepsDiagnosticLineSaveEnabledAndDisablesOpenTerminal(): Unit = runBlocking {
        val managerScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val tempDir = Files.createTempDirectory("pocketsec-ui-crash-pty-test").toFile()
        val fakeHandle = ImmediateExitFakePtyHandle(exitCode = 139)
        val fakeBridge = object : PtyProcessBridge {
            override fun spawn(
                executablePath: String,
                argv: List<String>,
                environment: Map<String, String>,
                workingDirectory: File?,
                rows: Int,
                cols: Int,
            ): PtyProcessHandle = fakeHandle
        }
        val fakeBackend = object : ExecutionBackend {
            override val mode: ExecutionMode = ExecutionMode.PROOT
            override fun isAvailable(): Boolean = true
            override fun buildInvocation(
                command: List<String>,
                config: ExecutionConfig,
            ): ProcessInvocation = ProcessInvocation(command = command, workingDirectory = tempDir)
            override fun execute(
                command: List<String>,
                config: ExecutionConfig,
                logStore: RingBufferLogStore?,
            ): Flow<ExecutionEvent> = emptyFlow()
            override fun cancelAll() = Unit
        }

        try {
            val manager = InteractiveToolSessionManager(
                scope = managerScope,
                backendProvider = { fakeBackend },
                rootfsDir = tempDir,
                outputArchiver = OutputArchiver(tempDir),
                ptyBridge = fakeBridge,
                ioDispatcher = Dispatchers.IO,
                flushIntervalMs = 20L,
                terminateGraceMs = 50L,
            )
            val repository = CatalogRepository(FileAssetReader(resolveAssetsDir()))
            val sshManifest = repository.loadManifest("ssh")

            manager.start(
                manifest = sshManifest,
                argv = listOf("ssh", "user@10.10.10.10"),
                displayCommand = "ssh user@10.10.10.10",
            )
            val exitedState = withTimeout(5_000L) {
                manager.state.first { state ->
                    !state.isRunning && state.exitCode == 139 && state.lines.isNotEmpty()
                }
            }

            assertTrue(exitedState.lines.any { it.text.contains("[PocketSec]") })
            assertTrue(InteractiveSessionUiPolicy.canSaveInteractiveLog(exitedState, "ssh"))
            assertFalse(InteractiveSessionUiPolicy.canOpenInteractiveTerminal(exitedState, "ssh"))
        } finally {
            managerScope.cancel()
            tempDir.deleteRecursively()
        }
    }

    private class ScriptedFakePtyHandle(
        initialOutput: String,
        private val exitCodeOnClose: Int,
    ) : PtyProcessHandle {
        override val pid: Int = 5150
        private val pendingBytes = initialOutput.toByteArray(Charsets.UTF_8)
        private val delivered = AtomicBoolean(false)
        private val exited = AtomicBoolean(false)
        private val unblockLatch = CountDownLatch(1)

        override fun read(buffer: ByteArray, offset: Int, length: Int): Int {
            if (delivered.compareAndSet(false, true)) {
                val count = minOf(pendingBytes.size, length)
                System.arraycopy(pendingBytes, 0, buffer, offset, count)
                return count
            }
            try {
                unblockLatch.await()
            } catch (_: InterruptedException) {
                // Unblocked on close.
            }
            return -1
        }

        override fun write(buffer: ByteArray, offset: Int, length: Int): Int = length
        override fun isEchoDisabled(): Boolean = false
        override fun setWindowSize(rows: Int, cols: Int): Boolean = true
        override fun signalProcessGroup(signal: Int): Boolean {
            release()
            return true
        }
        override fun waitFor(noHang: Boolean): Int {
            if (exited.get()) return exitCodeOnClose
            return if (noHang) -1 else {
                release()
                exitCodeOnClose
            }
        }
        override fun closeMaster() = release()
        fun release() {
            exited.set(true)
            unblockLatch.countDown()
        }
    }

    private class ImmediateExitFakePtyHandle(
        private val exitCode: Int,
    ) : PtyProcessHandle {
        override val pid: Int = 9999
        override fun read(buffer: ByteArray, offset: Int, length: Int): Int = -1
        override fun write(buffer: ByteArray, offset: Int, length: Int): Int = 0
        override fun isEchoDisabled(): Boolean = false
        override fun setWindowSize(rows: Int, cols: Int): Boolean = true
        override fun signalProcessGroup(signal: Int): Boolean = true
        override fun waitFor(noHang: Boolean): Int = exitCode
        override fun closeMaster() = Unit
    }

    private class BlockingFakePtyHandle : PtyProcessHandle {
        override val pid: Int = 4242
        val closed = AtomicBoolean(false)
        val sigTermCount = AtomicInteger(0)
        private val exited = AtomicBoolean(false)
        private val unblockLatch = CountDownLatch(1)

        override fun read(buffer: ByteArray, offset: Int, length: Int): Int {
            try {
                unblockLatch.await()
            } catch (_: InterruptedException) {
                // Unblocked on cancellation / close.
            }
            return -1
        }

        override fun write(buffer: ByteArray, offset: Int, length: Int): Int = length

        override fun isEchoDisabled(): Boolean = false

        override fun setWindowSize(rows: Int, cols: Int): Boolean = true

        override fun signalProcessGroup(signal: Int): Boolean {
            if (signal == PtyProcessBridge.SIGTERM) {
                sigTermCount.incrementAndGet()
            }
            release()
            return true
        }

        override fun waitFor(noHang: Boolean): Int {
            if (exited.get()) return 143
            return if (noHang) -1 else {
                release()
                143
            }
        }

        override fun closeMaster() {
            closed.set(true)
            release()
        }

        fun release() {
            exited.set(true)
            unblockLatch.countDown()
        }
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
