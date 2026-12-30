package com.aucorp.pocketsec.domain

import com.aucorp.pocketsec.core.ExecutionMode
import com.aucorp.pocketsec.data.AssetReader
import com.aucorp.pocketsec.data.CatalogRepository
import com.aucorp.pocketsec.domain.model.InstallSource
import com.aucorp.pocketsec.domain.model.LegalDistribution
import com.aucorp.pocketsec.domain.model.ModuleLegal
import com.aucorp.pocketsec.domain.model.ModuleType
import com.aucorp.pocketsec.domain.model.ToolExecutionMode
import com.aucorp.pocketsec.domain.model.ToolManifest
import kotlinx.serialization.json.JsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.File

class InteractiveExecutionPolicyTest {

    private lateinit var repository: CatalogRepository
    private lateinit var sshManifest: ToolManifest
    private lateinit var nmapManifest: ToolManifest
    private lateinit var netcatHybridManifest: ToolManifest
    private lateinit var radare2HybridManifest: ToolManifest
    private lateinit var resourceManifest: ToolManifest

    @Before
    fun setUp() {
        val assetsDir = resolveAssetsDir()
        repository = CatalogRepository(
            assetReader = object : AssetReader {
                override fun readText(assetPath: String): String {
                    return File(assetsDir, assetPath).readText(Charsets.UTF_8)
                }
            }
        )
        sshManifest = repository.loadManifest("ssh")
        nmapManifest = repository.loadManifest("nmap")
        netcatHybridManifest = repository.loadManifest("netcat").copy(executionMode = ToolExecutionMode.HYBRID)
        radare2HybridManifest = repository.loadManifest("radare2").copy(executionMode = ToolExecutionMode.HYBRID)
        resourceManifest = repository.loadManifest("ctf-mini-wordlists")
    }

    @Test
    fun sshIsAlwaysInteractiveRegardlessOfToggleState(): Unit {
        val whenOff = InteractiveExecutionPolicy.evaluate(
            manifest = sshManifest,
            formValues = mapOf("target" to "10.10.10.10"),
            interactiveToggleEnabled = false,
        )
        assertTrue(whenOff.useInteractivePty)
        assertTrue(whenOff.canEnableInteractiveMode)
        assertNull(whenOff.disabledReason)
        assertTrue(whenOff.suppressedParameterIds.isEmpty())

        val whenOn = InteractiveExecutionPolicy.evaluate(
            manifest = sshManifest,
            formValues = mapOf("target" to "10.10.10.10"),
            interactiveToggleEnabled = true,
        )
        assertTrue(whenOn.useInteractivePty)
        assertTrue(whenOn.canEnableInteractiveMode)
    }

    @Test
    fun standardToolsAndResourcesAreNeverInteractive(): Unit {
        val nmapDecision = InteractiveExecutionPolicy.evaluate(
            manifest = nmapManifest,
            formValues = mapOf("target" to "10.10.10.10"),
            interactiveToggleEnabled = true,
        )
        assertFalse(nmapDecision.useInteractivePty)
        assertFalse(nmapDecision.canEnableInteractiveMode)
        assertNull(nmapDecision.disabledReason)
        assertTrue(nmapDecision.suppressedParameterIds.isEmpty())

        val resourceDecision = InteractiveExecutionPolicy.evaluate(
            manifest = resourceManifest,
            formValues = emptyMap(),
            interactiveToggleEnabled = true,
        )
        assertFalse(resourceDecision.useInteractivePty)
        assertFalse(resourceDecision.canEnableInteractiveMode)
    }

    @Test
    fun netcatZeroIoDisablesInteractiveModeAndPreservesAllExistingPresets(): Unit {
        // String "true", Boolean true, and JsonPrimitive(true) all disable interactive mode.
        for (zeroIoValue in listOf<Any>("true", true, JsonPrimitive(true))) {
            val decision = InteractiveExecutionPolicy.evaluate(
                manifest = netcatHybridManifest,
                formValues = mapOf("zero_io" to zeroIoValue, "target" to "10.10.10.10", "port" to "80"),
                interactiveToggleEnabled = true,
            )
            assertFalse(decision.canEnableInteractiveMode)
            assertFalse(decision.useInteractivePty)
            assertEquals(InteractiveExecutionPolicy.NETCAT_ZERO_IO_DISABLED_REASON, decision.disabledReason)
            assertTrue(decision.suppressedParameterIds.isEmpty())
            assertTrue(decision.suppressedParameterNotes.isEmpty())
        }

        // Without zero_io, netcat honors interactiveToggleEnabled.
        val listenOff = InteractiveExecutionPolicy.evaluate(
            manifest = netcatHybridManifest,
            formValues = mapOf("listen_mode" to "true", "port" to "4444", "timeout" to "3"),
            interactiveToggleEnabled = false,
        )
        assertTrue(listenOff.canEnableInteractiveMode)
        assertFalse(listenOff.useInteractivePty)
        assertNull(listenOff.disabledReason)
        assertTrue(listenOff.suppressedParameterIds.isEmpty())
        assertNull(listenOff.suppressionNote)
        assertTrue(listenOff.suppressedParameterNotes.isEmpty())

        val listenOn = InteractiveExecutionPolicy.evaluate(
            manifest = netcatHybridManifest,
            formValues = mapOf("listen_mode" to "true", "zero_io" to "false", "port" to "4444", "timeout" to "3"),
            interactiveToggleEnabled = true,
        )
        assertTrue(listenOn.canEnableInteractiveMode)
        assertTrue(listenOn.useInteractivePty)
        assertNull(listenOn.disabledReason)
        assertEquals(setOf("timeout"), listenOn.suppressedParameterIds)
        assertEquals(InteractiveExecutionPolicy.NETCAT_TIMEOUT_CARD_SUPPRESSION_NOTE, listenOn.suppressionNote)
        assertEquals(
            mapOf("timeout" to InteractiveExecutionPolicy.NETCAT_TIMEOUT_SUPPRESSION_NOTE),
            listenOn.suppressedParameterNotes,
        )

        // All existing netcat presets remain 100% intact.
        val tcpCheck = netcatHybridManifest.presets.first { it.id == "tcp_port_check" }
        assertEquals(
            listOf("nc", "-z", "-v", "-w", "3", "scanme.nmap.org", "80"),
            SafeCommandBuilder.buildFromPreset(
                manifest = netcatHybridManifest,
                preset = tcpCheck,
                overrides = mapOf("target" to "scanme.nmap.org"),
                executionMode = ExecutionMode.PROOT,
            ),
        )

        val udpProbe = netcatHybridManifest.presets.first { it.id == "udp_probe" }
        assertEquals(
            listOf("nc", "-z", "-v", "-u", "-w", "3", "10.10.10.10", "161"),
            SafeCommandBuilder.buildFromPreset(
                manifest = netcatHybridManifest,
                preset = udpProbe,
                overrides = mapOf("target" to "10.10.10.10"),
                executionMode = ExecutionMode.PROOT,
            ),
        )

        val listener = netcatHybridManifest.presets.first { it.id == "listener_4444" }
        assertEquals(
            listOf("nc", "-l", "-v", "4444"),
            SafeCommandBuilder.buildFromPreset(
                manifest = netcatHybridManifest,
                preset = listener,
                overrides = emptyMap(),
                executionMode = ExecutionMode.PROOT,
            ),
        )
    }

    @Test
    fun netcatSuppressesTimeoutInInteractiveModeAndRestoresItInStandardMode(): Unit {
        val values = linkedMapOf<String, Any?>(
            "target" to "10.10.10.10",
            "port" to "4444",
            "verbose" to true,
            "timeout" to "3",
        )

        val interactiveDecision = InteractiveExecutionPolicy.evaluate(
            manifest = netcatHybridManifest,
            formValues = values,
            interactiveToggleEnabled = true,
        )
        assertTrue(interactiveDecision.useInteractivePty)
        assertTrue(interactiveDecision.canEnableInteractiveMode)
        assertEquals(setOf("timeout"), interactiveDecision.suppressedParameterIds)
        assertEquals(
            InteractiveExecutionPolicy.NETCAT_TIMEOUT_CARD_SUPPRESSION_NOTE,
            interactiveDecision.suppressionNote,
        )
        assertEquals(
            InteractiveExecutionPolicy.NETCAT_TIMEOUT_SUPPRESSION_NOTE,
            interactiveDecision.suppressedParameterNotes["timeout"],
        )

        val interactiveArgv = SafeCommandBuilder.buildForInteractiveMode(
            manifest = netcatHybridManifest,
            values = values,
            executionMode = ExecutionMode.PROOT,
            interactiveToggleEnabled = true,
        )
        assertEquals(listOf("nc", "-v", "10.10.10.10", "4444"), interactiveArgv)
        assertFalse("-w" in interactiveArgv)
        assertFalse("3" in interactiveArgv)
        // Underlying form value must remain preserved for when interactive mode is turned off.
        assertEquals("3", values["timeout"])

        // Turning interactive mode back off restores `-w 3` cleanly.
        val standardArgv = SafeCommandBuilder.buildForInteractiveMode(
            manifest = netcatHybridManifest,
            values = values,
            executionMode = ExecutionMode.PROOT,
            interactiveToggleEnabled = false,
        )
        assertEquals(listOf("nc", "-v", "-w", "3", "10.10.10.10", "4444"), standardArgv)
    }

    @Test
    fun radare2PreservesQuietInStandardModeAndSuppressesQuietInInteractiveMode(): Unit {
        val values = linkedMapOf<String, Any?>(
            "file_path" to "/work/challenge.elf",
            "auto_analyze" to true,
            "quiet" to true,
            "command" to "aaa",
        )

        val standardDecision = InteractiveExecutionPolicy.evaluate(
            manifest = radare2HybridManifest,
            formValues = values,
            interactiveToggleEnabled = false,
        )
        assertTrue(standardDecision.canEnableInteractiveMode)
        assertFalse(standardDecision.useInteractivePty)
        assertTrue(standardDecision.suppressedParameterIds.isEmpty())
        assertNull(standardDecision.suppressionNote)
        assertTrue(standardDecision.suppressedParameterNotes.isEmpty())

        val standardArgv = SafeCommandBuilder.buildForInteractiveMode(
            manifest = radare2HybridManifest,
            values = values,
            executionMode = ExecutionMode.PROOT,
            interactiveToggleEnabled = false,
        )
        assertEquals(
            listOf("r2", "-A", "-q", "-c", "aaa", "/work/challenge.elf"),
            standardArgv,
        )

        val interactiveDecision = InteractiveExecutionPolicy.evaluate(
            manifest = radare2HybridManifest,
            formValues = values,
            interactiveToggleEnabled = true,
        )
        assertTrue(interactiveDecision.canEnableInteractiveMode)
        assertTrue(interactiveDecision.useInteractivePty)
        assertEquals(setOf("quiet"), interactiveDecision.suppressedParameterIds)
        assertEquals(
            InteractiveExecutionPolicy.RADARE2_QUIET_SUPPRESSION_NOTE,
            interactiveDecision.suppressionNote,
        )
        assertEquals(
            mapOf("quiet" to InteractiveExecutionPolicy.RADARE2_QUIET_SUPPRESSION_NOTE),
            interactiveDecision.suppressedParameterNotes,
        )

        val interactiveArgv = SafeCommandBuilder.buildForInteractiveMode(
            manifest = radare2HybridManifest,
            values = values,
            executionMode = ExecutionMode.PROOT,
            interactiveToggleEnabled = true,
        )
        assertEquals(
            listOf("r2", "-A", "-c", "aaa", "/work/challenge.elf"),
            interactiveArgv,
        )
        assertFalse("-q" in interactiveArgv)
        // Caller's underlying form map must remain untouched.
        assertEquals(true, values["quiet"])
    }

    @Test
    fun suppressedParametersNeverWeakenValidationOnRemainingActiveArguments(): Unit {
        assertThrows(CommandBuildException.InvalidInputException::class.java) {
            SafeCommandBuilder.buildForInteractiveMode(
                manifest = radare2HybridManifest,
                values = mapOf(
                    "file_path" to "/work/challenge.elf",
                    "quiet" to true,
                    "command" to "afl; id",
                ),
                executionMode = ExecutionMode.PROOT,
                interactiveToggleEnabled = true,
            )
        }
    }

    @Test
    fun genericHybridToolHonorsToggleWithoutParameterSuppression(): Unit {
        val genericHybrid = ToolManifest(
            id = "custom-hybrid",
            name = "Custom Hybrid",
            moduleType = ModuleType.TOOL,
            executionMode = ToolExecutionMode.HYBRID,
            category = ModuleCategory.NETWORK,
            binary = "custom",
            installSource = InstallSource.ALPINE_APK,
            estimatedSizeMb = 1.0,
            guidePath = "guides/custom-hybrid.md",
            legal = ModuleLegal(
                licenseSpdx = "MIT",
                upstreamUrl = "https://example.org",
                licenseUrl = "https://example.org/LICENSE",
                distribution = LegalDistribution.RUNTIME_DOWNLOAD,
            ),
            parameters = emptyList(),
        )

        val off = InteractiveExecutionPolicy.evaluate(genericHybrid, interactiveToggleEnabled = false)
        assertTrue(off.canEnableInteractiveMode)
        assertFalse(off.useInteractivePty)
        assertTrue(off.suppressedParameterIds.isEmpty())

        val on = InteractiveExecutionPolicy.evaluate(genericHybrid, interactiveToggleEnabled = true)
        assertTrue(on.canEnableInteractiveMode)
        assertTrue(on.useInteractivePty)
        assertTrue(on.suppressedParameterIds.isEmpty())
    }

    @Test
    fun v030HybridToolsSuppressOneShotParamsAndSupportInteractiveToggle(): Unit {
        fun hybridTool(id: String): ToolManifest = ToolManifest(
            id = id,
            name = id,
            moduleType = ModuleType.TOOL,
            executionMode = ToolExecutionMode.HYBRID,
            category = ModuleCategory.NETWORK,
            binary = id,
            installSource = InstallSource.ALPINE_APK,
            estimatedSizeMb = 2.0,
            guidePath = "guides/$id.md",
            legal = ModuleLegal(
                licenseSpdx = "MIT",
                upstreamUrl = "https://example.org",
                licenseUrl = "https://example.org/LICENSE",
                distribution = LegalDistribution.RUNTIME_DOWNLOAD,
            ),
            parameters = emptyList(),
        )

        val sqliteOn = InteractiveExecutionPolicy.evaluate(hybridTool("sqlite3"), interactiveToggleEnabled = true)
        assertTrue(sqliteOn.useInteractivePty)
        assertEquals(setOf("sql_query"), sqliteOn.suppressedParameterIds)
        assertEquals(
            InteractiveExecutionPolicy.SQLITE_QUERY_SUPPRESSION_NOTE,
            sqliteOn.suppressedParameterNotes["sql_query"],
        )
        assertFalse(InteractiveExecutionPolicy.evaluate(hybridTool("sqlite3"), interactiveToggleEnabled = false).useInteractivePty)

        val psqlOn = InteractiveExecutionPolicy.evaluate(hybridTool("psql"), interactiveToggleEnabled = true)
        assertTrue(psqlOn.useInteractivePty)
        assertEquals(setOf("command"), psqlOn.suppressedParameterIds)
        assertEquals(
            InteractiveExecutionPolicy.PSQL_COMMAND_SUPPRESSION_NOTE,
            psqlOn.suppressedParameterNotes["command"],
        )

        val redisOn = InteractiveExecutionPolicy.evaluate(hybridTool("redis-cli"), interactiveToggleEnabled = true)
        assertTrue(redisOn.useInteractivePty)
        assertEquals(setOf("command"), redisOn.suppressedParameterIds)
        assertEquals(
            InteractiveExecutionPolicy.REDIS_COMMAND_SUPPRESSION_NOTE,
            redisOn.suppressedParameterNotes["command"],
        )

        for (id in listOf("sftp", "socat")) {
            val tool = hybridTool(id)
            val off = InteractiveExecutionPolicy.evaluate(tool, interactiveToggleEnabled = false)
            assertTrue(off.canEnableInteractiveMode)
            assertFalse(off.useInteractivePty)
            val on = InteractiveExecutionPolicy.evaluate(tool, interactiveToggleEnabled = true)
            assertTrue(on.canEnableInteractiveMode)
            assertTrue(on.useInteractivePty)
            assertTrue(on.suppressedParameterIds.isEmpty())
        }
    }

    private companion object {
        fun resolveAssetsDir(): File {
            val candidates = listOf(
                File("src/main/assets"),
                File("app/src/main/assets"),
            )
            return candidates.firstOrNull { it.isDirectory }
                ?: error("Unable to locate app/src/main/assets from ${File(".").absolutePath}")
        }
    }
}
