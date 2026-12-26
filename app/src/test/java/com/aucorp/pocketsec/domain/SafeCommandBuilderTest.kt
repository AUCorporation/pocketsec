package com.aucorp.pocketsec.domain

import com.aucorp.pocketsec.core.ExecutionMode
import com.aucorp.pocketsec.data.AssetReader
import com.aucorp.pocketsec.data.CatalogRepository
import com.aucorp.pocketsec.domain.model.InputFormat
import com.aucorp.pocketsec.domain.model.InstallSource
import com.aucorp.pocketsec.domain.model.LegalDistribution
import com.aucorp.pocketsec.domain.model.ModuleLegal
import com.aucorp.pocketsec.domain.model.ModuleType
import com.aucorp.pocketsec.domain.model.ParameterType
import com.aucorp.pocketsec.domain.model.ToolManifest
import com.aucorp.pocketsec.domain.model.ToolParameter
import com.aucorp.pocketsec.domain.model.ValueSeparator
import com.aucorp.pocketsec.domain.validator.InputValidator
import com.aucorp.pocketsec.domain.validator.ValidationResult
import kotlinx.serialization.json.booleanOrNull
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.File

class SafeCommandBuilderTest {

    private lateinit var repository: CatalogRepository
    private lateinit var nmapManifest: ToolManifest

    @Before
    fun setUp() {
        val assetsDir = resolveAssetsDir()
        repository = CatalogRepository(FileAssetReader(assetsDir))
        nmapManifest = repository.loadManifest("nmap")
    }

    @Test
    fun catalogRepositoryDeserializesRealIndexManifestAndGuide() {
        val index = repository.loadIndex()
        assertEquals(1, index.schemaVersion)
        assertTrue(index.modules.any { it.id == "nmap" && it.category == ModuleCategory.NETWORK })

        assertEquals("nmap", nmapManifest.id)
        assertEquals("nmap", nmapManifest.binary)
        assertEquals(InstallSource.ALPINE_APK, nmapManifest.installSource)
        assertEquals(ModuleCategory.NETWORK, nmapManifest.category)
        assertEquals(4, nmapManifest.presets.size)

        val unprivilegedParam = nmapManifest.parameters.first { it.id == "unprivileged_mode" }
        assertEquals(true, unprivilegedParam.defaultValue?.booleanOrNull)
        val skipDiscoveryParam = nmapManifest.parameters.first { it.id == "skip_host_discovery" }
        assertEquals(true, skipDiscoveryParam.defaultValue?.booleanOrNull)
        val noDnsParam = nmapManifest.parameters.first { it.id == "no_dns_resolution" }
        assertEquals(false, noDnsParam.defaultValue?.booleanOrNull)

        val guideText = repository.loadGuide(nmapManifest.guidePath)
        assertTrue(guideText.isNotBlank())
    }

    @Test
    fun catalogRepositoryRejectsPathTraversalInIdsAndGuidePaths() {
        assertThrows(IllegalArgumentException::class.java) {
            repository.loadManifest("../etc/passwd")
        }
        assertThrows(IllegalArgumentException::class.java) {
            repository.loadManifest("nmap/../../secret")
        }
        assertThrows(IllegalArgumentException::class.java) {
            repository.loadGuide("guides/../../etc/passwd")
        }
        assertThrows(IllegalArgumentException::class.java) {
            repository.loadGuide("catalog/nmap.json")
        }
    }

    @Test
    fun nmapPresetsBuildExactExpectedArgumentVectors() {
        val quickPreset = nmapManifest.presets.first { it.id == "ctf_quick_web" }
        val quickArgs = SafeCommandBuilder.buildFromPreset(
            manifest = nmapManifest,
            preset = quickPreset,
            overrides = mapOf("target" to "10.10.10.10"),
            executionMode = ExecutionMode.PROOT,
        )
        assertEquals(
            listOf("nmap", "--unprivileged", "-sT", "-sV", "-sC", "-Pn", "-n", "-T4", "10.10.10.10"),
            quickArgs,
        )

        val webPortsPreset = nmapManifest.presets.first { it.id == "web_ports_only" }
        val webPortsArgs = SafeCommandBuilder.buildFromPreset(
            manifest = nmapManifest,
            preset = webPortsPreset,
            overrides = mapOf("target" to "10.10.10.10"),
            executionMode = ExecutionMode.PROOT,
        )
        assertEquals(
            listOf("nmap", "--unprivileged", "-sT", "-Pn", "-n", "-p", "80,443,8080,8443", "-T4", "10.10.10.10"),
            webPortsArgs,
        )

        val deepRootPreset = nmapManifest.presets.first { it.id == "deep_root_scan" }
        val deepRootArgs = SafeCommandBuilder.buildFromPreset(
            manifest = nmapManifest,
            preset = deepRootPreset,
            overrides = mapOf("target" to "10.10.10.10"),
            executionMode = ExecutionMode.ROOT,
        )
        assertEquals(
            listOf("nmap", "-sS", "-O", "-sV", "-T3", "10.10.10.10"),
            deepRootArgs,
        )

        val fullSweepPreset = nmapManifest.presets.first { it.id == "full_tcp_sweep" }
        val fullSweepArgs = SafeCommandBuilder.buildFromPreset(
            manifest = nmapManifest,
            preset = fullSweepPreset,
            overrides = mapOf("target" to "192.168.1.0/24"),
            executionMode = ExecutionMode.PROOT,
        )
        assertEquals(
            listOf("nmap", "--unprivileged", "-sT", "-Pn", "-p-", "-T4", "192.168.1.0/24"),
            fullSweepArgs,
        )
    }

    @Test
    fun rejectsCommandInjectionAndOptionInjectionOnTarget() {
        val maliciousPayloads = listOf(
            "10.10.10.10; id",
            "10.10.10.10\$(whoami)",
            "10.10.10.10`id`",
            "10.10.10.10 | cat /etc/passwd",
            "10.10.10.10 & echo pwned",
            "10.10.10.10 > /tmp/x",
            "10.10.10.10 < /etc/passwd",
            "10.10.10.10\nid",
            "10.10.10.10\rid",
            "10.10.10.10\u0000id",
            "--script=evil",
            "-iL",
        )

        for (payload in maliciousPayloads) {
            assertThrows(
                "Expected payload '$payload' to be rejected",
                CommandBuildException.InvalidInputException::class.java,
            ) {
                SafeCommandBuilder.build(
                    manifest = nmapManifest,
                    values = mapOf("target" to payload),
                    executionMode = ExecutionMode.PROOT,
                )
            }
        }
    }

    @Test
    fun rejectsControlCharactersEvenOnOptionalParameters() {
        assertThrows(CommandBuildException.InvalidInputException::class.java) {
            SafeCommandBuilder.build(
                manifest = nmapManifest,
                values = mapOf(
                    "target" to "10.10.10.10",
                    "ports" to "\n",
                ),
                executionMode = ExecutionMode.PROOT,
            )
        }
        assertThrows(CommandBuildException.InvalidInputException::class.java) {
            SafeCommandBuilder.build(
                manifest = nmapManifest,
                values = mapOf(
                    "target" to "10.10.10.10",
                    "ports" to "\u0000",
                ),
                executionMode = ExecutionMode.PROOT,
            )
        }
    }

    @Test
    fun validatesIpCidrIpv6AndHostnameFormats() {
        val validHosts = listOf(
            "10.10.10.10",
            "192.168.1.0/24",
            "0.0.0.0/0",
            "::1",
            "2001:db8::1",
            "2001:db8::/32",
            "fe80::1",
            "scanme.nmap.org",
            "ctf-box-1.htb",
            "localhost",
        )
        for (host in validHosts) {
            val result = InputValidator.validate(host, InputFormat.IP_OR_HOST)
            assertTrue("Expected '$host' to be valid, got $result", result is ValidationResult.Valid)
        }

        val invalidHosts = listOf(
            "256.1.1.1",
            "999.999.999.999",
            "192.168.1.0/33",
            "192.168.1.0/-1",
            "010.0.0.1",
            "2001:db8:::1",
            "2001:db8::1/129",
            "-example.com",
            "example.com/path",
            "bad host.com",
            "10.10.10.10;id",
        )
        for (host in invalidHosts) {
            val result = InputValidator.validate(host, InputFormat.IP_OR_HOST)
            assertTrue("Expected '$host' to be invalid, got $result", result is ValidationResult.Invalid)
        }
    }

    @Test
    fun validatesPortRangesAndRejectsMalformedOrOutOfBoundsPorts() {
        val validPorts = listOf("80", "22,80,443", "1-1000", "1-65535", "22,80-90,443")
        for (ports in validPorts) {
            val args = SafeCommandBuilder.build(
                manifest = nmapManifest,
                values = mapOf("target" to "10.10.10.10", "ports" to ports),
                executionMode = ExecutionMode.PROOT,
            )
            assertEquals(listOf("nmap", "-p", ports, "10.10.10.10"), args)
        }

        val invalidPorts = listOf("0", "70000", "abc", "1000-80", "80,,443", ",80", "80,", "1-65536", "80;id")
        for (ports in invalidPorts) {
            assertThrows(
                "Expected ports '$ports' to be rejected",
                CommandBuildException.InvalidInputException::class.java,
            ) {
                SafeCommandBuilder.build(
                    manifest = nmapManifest,
                    values = mapOf("target" to "10.10.10.10", "ports" to ports),
                    executionMode = ExecutionMode.PROOT,
                )
            }
        }
    }

    @Test
    fun validatesUrlsAndWordlistPaths() {
        val validUrls = listOf(
            "http://10.10.10.10",
            "https://example.com/login",
            "http://10.10.10.10:8080/api/v1",
            "http://[::1]:8000/status",
            "http://example.com/a?x=1&y=2",
        )
        for (url in validUrls) {
            val result = InputValidator.validate(url, InputFormat.URL)
            assertTrue("Expected URL '$url' to be valid, got $result", result is ValidationResult.Valid)
        }

        val invalidUrls = listOf(
            "ftp://example.com",
            "javascript:alert(1)",
            "https://",
            "http://example.com/a;id",
            "http://example.com/a&b",
            "http://example.com/a?x=1;id",
            "http://bad host.com",
            "-https://example.com",
        )
        for (url in invalidUrls) {
            val result = InputValidator.validate(url, InputFormat.URL)
            assertTrue("Expected URL '$url' to be invalid, got $result", result is ValidationResult.Invalid)
        }

        val validWordlists = listOf(
            "/usr/share/wordlists/common.txt",
            "/usr/share/wordlists/dirb/small.txt",
            "/work/custom-words.txt",
        )
        for (path in validWordlists) {
            val result = InputValidator.validate(path, InputFormat.WORDLIST_PATH)
            assertTrue("Expected wordlist '$path' to be valid, got $result", result is ValidationResult.Valid)
        }

        val invalidWordlists = listOf(
            "../../etc/passwd",
            "/usr/share/wordlists/../../etc/passwd",
            "/work/../etc/shadow",
            "/etc/passwd",
            "/usr/share/wordlists/",
            "/work/",
            "/usr/share/wordlists/common.txt;id",
            "/usr/share/wordlists/common.txt\u0000",
        )
        for (path in invalidWordlists) {
            val result = InputValidator.validate(path, InputFormat.WORDLIST_PATH)
            assertTrue("Expected wordlist '$path' to be invalid, got $result", result is ValidationResult.Invalid)
        }

        val validFilePaths = listOf(
            "/work/.ephemeral/exiftool/photo.jpg",
            "/work/.ephemeral/john/hashes.txt",
            "/work/sample.bin",
        )
        for (path in validFilePaths) {
            val result = InputValidator.validate(path, InputFormat.FILE_PATH)
            assertTrue("Expected file_path '$path' to be valid, got $result", result is ValidationResult.Valid)
        }

        val invalidFilePaths = listOf(
            "/usr/share/wordlists/common.txt",
            "/etc/passwd",
            "/work/../etc/passwd",
            "/work/./sample.bin",
            "/work//sample.bin",
            "/work/",
            "../../etc/passwd",
            "/work/sample.bin;id",
        )
        for (path in invalidFilePaths) {
            val result = InputValidator.validate(path, InputFormat.FILE_PATH)
            assertTrue("Expected file_path '$path' to be invalid, got $result", result is ValidationResult.Invalid)
        }
    }

    @Test
    fun validatesNetworkInterfaceFormatAndEnforcesRootGate() {
        val inferred = InputValidator.inferFormat(
            ToolParameter(id = "capture_interface", label = "Interface", type = ParameterType.TEXT)
        )
        assertEquals(InputFormat.NETWORK_INTERFACE, inferred)

        val validInterfaces = listOf("wlan0", "tun0", "eth0", "rmnet_data0")
        for (iface in validInterfaces) {
            val args = SafeCommandBuilder.build(
                manifest = nmapManifest,
                values = mapOf("target" to "10.10.10.10", "network_interface" to iface),
                executionMode = ExecutionMode.ROOT,
            )
            assertEquals(listOf("nmap", "-e", iface, "10.10.10.10"), args)
        }

        // Rejected in PROOT mode via RootRequiredException.
        assertThrows(CommandBuildException.RootRequiredException::class.java) {
            SafeCommandBuilder.build(
                manifest = nmapManifest,
                values = mapOf("target" to "10.10.10.10", "network_interface" to "wlan0"),
                executionMode = ExecutionMode.PROOT,
            )
        }

        val invalidInterfaces = listOf(
            "-oN",
            "wlan0;id",
            "../eth0",
            ".wlan0",
            "interface_longer_than_15_chars",
            "wlan 0",
            "eth0/1",
            "a..b",
        )
        for (badIface in invalidInterfaces) {
            assertThrows(
                "Expected network_interface '$badIface' to be rejected",
                CommandBuildException.InvalidInputException::class.java,
            ) {
                SafeCommandBuilder.build(
                    manifest = nmapManifest,
                    values = mapOf("target" to "10.10.10.10", "network_interface" to badIface),
                    executionMode = ExecutionMode.ROOT,
                )
            }
        }
    }

    @Test
    fun enforcesRootLockInProotAndAllowsInRootMode() {
        // -sS rejected in PROOT
        assertThrows(CommandBuildException.RootRequiredException::class.java) {
            SafeCommandBuilder.build(
                manifest = nmapManifest,
                values = mapOf("target" to "10.10.10.10", "syn_scan" to true),
                executionMode = ExecutionMode.PROOT,
            )
        }

        // -O rejected in PROOT
        assertThrows(CommandBuildException.RootRequiredException::class.java) {
            SafeCommandBuilder.build(
                manifest = nmapManifest,
                values = mapOf("target" to "10.10.10.10", "os_detection" to true),
                executionMode = ExecutionMode.PROOT,
            )
        }

        // Both allowed in ROOT
        val rootArgs = SafeCommandBuilder.build(
            manifest = nmapManifest,
            values = mapOf(
                "target" to "10.10.10.10",
                "syn_scan" to true,
                "os_detection" to true,
            ),
            executionMode = ExecutionMode.ROOT,
        )
        assertEquals(listOf("nmap", "-sS", "-O", "10.10.10.10"), rootArgs)
    }

    @Test
    fun enforcesConflictsWithInBothDirections() {
        // tcp_connect + syn_scan
        assertThrows(CommandBuildException.ConflictingParametersException::class.java) {
            SafeCommandBuilder.build(
                manifest = nmapManifest,
                values = mapOf(
                    "target" to "10.10.10.10",
                    "tcp_connect" to true,
                    "syn_scan" to true,
                ),
                executionMode = ExecutionMode.ROOT,
            )
        }

        // unprivileged_mode (--unprivileged) + syn_scan (-sS)
        assertThrows(CommandBuildException.ConflictingParametersException::class.java) {
            SafeCommandBuilder.build(
                manifest = nmapManifest,
                values = mapOf(
                    "target" to "10.10.10.10",
                    "unprivileged_mode" to true,
                    "syn_scan" to true,
                ),
                executionMode = ExecutionMode.ROOT,
            )
        }

        // unprivileged_mode (--unprivileged) + os_detection (-O)
        assertThrows(CommandBuildException.ConflictingParametersException::class.java) {
            SafeCommandBuilder.build(
                manifest = nmapManifest,
                values = mapOf(
                    "target" to "10.10.10.10",
                    "unprivileged_mode" to true,
                    "os_detection" to true,
                ),
                executionMode = ExecutionMode.ROOT,
            )
        }

        // ports + all_ports
        assertThrows(CommandBuildException.ConflictingParametersException::class.java) {
            SafeCommandBuilder.build(
                manifest = nmapManifest,
                values = mapOf(
                    "target" to "10.10.10.10",
                    "ports" to "80,443",
                    "all_ports" to true,
                ),
                executionMode = ExecutionMode.PROOT,
            )
        }

        // Unidirectional conflict declaration must still reject when both are active.
        val oneWayManifest = ToolManifest(
            id = "demo",
            name = "Demo",
            category = ModuleCategory.WEB,
            binary = "demo",
            installSource = InstallSource.ALPINE_APK,
            estimatedSizeMb = 1.0,
            guidePath = "guides/demo.md",
            legal = TEST_LEGAL,
            parameters = listOf(
                ToolParameter(id = "first", label = "First", flag = "-a", type = ParameterType.TOGGLE),
                ToolParameter(
                    id = "second",
                    label = "Second",
                    flag = "-b",
                    type = ParameterType.TOGGLE,
                    conflictsWith = listOf("first"),
                ),
            ),
        )
        assertThrows(CommandBuildException.ConflictingParametersException::class.java) {
            SafeCommandBuilder.build(
                manifest = oneWayManifest,
                values = mapOf("first" to true, "second" to true),
                executionMode = ExecutionMode.PROOT,
            )
        }
    }

    @Test
    fun enforcesRequiredParametersUnknownKeysSelectAllowlistAndManifestSafety() {
        // Missing required target
        assertThrows(CommandBuildException.MissingRequiredParameterException::class.java) {
            SafeCommandBuilder.build(
                manifest = nmapManifest,
                values = mapOf("tcp_connect" to true),
                executionMode = ExecutionMode.PROOT,
            )
        }

        // Unknown parameter key
        assertThrows(CommandBuildException.UnknownParameterException::class.java) {
            SafeCommandBuilder.build(
                manifest = nmapManifest,
                values = mapOf("target" to "10.10.10.10", "evil_flag" to "--script=all"),
                executionMode = ExecutionMode.PROOT,
            )
        }

        // Select value outside allowlist
        assertThrows(CommandBuildException.InvalidInputException::class.java) {
            SafeCommandBuilder.build(
                manifest = nmapManifest,
                values = mapOf("target" to "10.10.10.10", "timing" to "-T5"),
                executionMode = ExecutionMode.PROOT,
            )
        }

        // Invalid binary in manifest (metachars, leading '-', leading '.')
        for (badBinary in listOf("nmap; rm -rf /", "-nmap", ".hidden")) {
            val badBinaryManifest = nmapManifest.copy(binary = badBinary)
            assertThrows(
                "Expected binary '$badBinary' to be rejected",
                CommandBuildException.InvalidManifestException::class.java,
            ) {
                SafeCommandBuilder.build(
                    manifest = badBinaryManifest,
                    values = mapOf("target" to "10.10.10.10"),
                    executionMode = ExecutionMode.PROOT,
                )
            }
        }

        // Leading whitespace before '-' must not bypass option-injection check on GENERIC.
        assertTrue(
            InputValidator.validate(" -flag", InputFormat.GENERIC) is ValidationResult.Invalid
        )
        assertTrue(
            InputValidator.validate("   --script=evil", InputFormat.GENERIC) is ValidationResult.Invalid
        )

        // Negative flagged integer must be rejected by default (prevents option spoofing).
        val numberManifest = ToolManifest(
            id = "numtool",
            name = "NumTool",
            category = ModuleCategory.WEB,
            binary = "numtool",
            installSource = InstallSource.ALPINE_APK,
            estimatedSizeMb = 1.0,
            guidePath = "guides/numtool.md",
            legal = TEST_LEGAL,
            parameters = listOf(
                ToolParameter(
                    id = "threads",
                    label = "Threads",
                    flag = "-t",
                    type = ParameterType.NUMBER,
                ),
            ),
        )
        assertEquals(
            listOf("numtool", "-t", "10"),
            SafeCommandBuilder.build(numberManifest, mapOf("threads" to 10), ExecutionMode.PROOT),
        )
        assertThrows(CommandBuildException.InvalidInputException::class.java) {
            SafeCommandBuilder.build(numberManifest, mapOf("threads" to -5), ExecutionMode.PROOT)
        }
    }

    @Test
    fun netcatZeroIoPresetBuildsPositionalPortCommand() {
        val netcatManifest = repository.loadManifest("netcat")
        val preset = netcatManifest.presets.first { it.id == "tcp_port_check" }

        val argvWithPortOverride = SafeCommandBuilder.buildFromPreset(
            manifest = netcatManifest,
            preset = preset,
            overrides = mapOf("target" to "scanme.nmap.org", "port" to "80"),
            executionMode = ExecutionMode.PROOT,
        )
        assertEquals(
            listOf("nc", "-z", "-v", "-w", "3", "scanme.nmap.org", "80"),
            argvWithPortOverride,
        )
        assertTrue("-p" !in argvWithPortOverride)

        val argvWithPresetPort = SafeCommandBuilder.buildFromPreset(
            manifest = netcatManifest,
            preset = preset,
            overrides = mapOf("target" to "scanme.nmap.org"),
            executionMode = ExecutionMode.PROOT,
        )
        assertEquals(
            listOf("nc", "-z", "-v", "-w", "3", "scanme.nmap.org", "80"),
            argvWithPresetPort,
        )
        assertTrue("-p" !in argvWithPresetPort)
    }

    @Test
    fun netcatListenModePresetBuildsPositionalPortWithoutSourcePortFlag() {
        val netcatManifest = repository.loadManifest("netcat")
        val preset = netcatManifest.presets.first { it.id == "listener_4444" }

        val argv = SafeCommandBuilder.buildFromPreset(
            manifest = netcatManifest,
            preset = preset,
            overrides = emptyMap(),
            executionMode = ExecutionMode.PROOT,
        )
        assertEquals(
            listOf("nc", "-l", "-v", "4444"),
            argv,
        )
        assertTrue("-p" !in argv)
    }

    @Test
    fun netcatRejectsListenModeCombinedWithSourcePortFlag() {
        val netcatManifest = repository.loadManifest("netcat")

        assertThrows(CommandBuildException.ConflictingParametersException::class.java) {
            SafeCommandBuilder.build(
                manifest = netcatManifest,
                values = mapOf(
                    "listen_mode" to true,
                    "source_port" to "50000",
                    "port" to "4444",
                ),
                executionMode = ExecutionMode.PROOT,
            )
        }
    }

    @Test
    fun netcatSourcePortFlagWorksInClientMode() {
        val netcatManifest = repository.loadManifest("netcat")

        val argv = SafeCommandBuilder.build(
            manifest = netcatManifest,
            values = mapOf(
                "target" to "scanme.nmap.org",
                "port" to "80",
                "source_port" to "50000",
                "zero_io" to true,
            ),
            executionMode = ExecutionMode.PROOT,
        )
        assertEquals(
            listOf("nc", "-p", "50000", "-z", "scanme.nmap.org", "80"),
            argv,
        )
    }

    @Test
    fun ordersPositionalArgumentsByExplicitPositionAndRejectsInvalidPositionManifests() {
        val outOfOrderManifest = ToolManifest(
            id = "pos-demo",
            name = "Positional Demo",
            category = ModuleCategory.NETWORK,
            binary = "demo",
            installSource = InstallSource.ALPINE_APK,
            estimatedSizeMb = 1.0,
            guidePath = "guides/demo.md",
            legal = TEST_LEGAL,
            parameters = listOf(
                ToolParameter(
                    id = "port",
                    label = "Port",
                    position = 2,
                    type = ParameterType.NUMBER,
                    inputFormat = InputFormat.INTEGER,
                ),
                ToolParameter(
                    id = "verbose",
                    label = "Verbose",
                    flag = "-v",
                    type = ParameterType.TOGGLE,
                ),
                ToolParameter(
                    id = "host",
                    label = "Host",
                    position = 1,
                    type = ParameterType.TEXT,
                    inputFormat = InputFormat.IP_OR_HOST,
                ),
            ),
        )
        assertEquals(
            listOf("demo", "-v", "10.10.10.10", "8080"),
            SafeCommandBuilder.build(
                manifest = outOfOrderManifest,
                values = mapOf("port" to "8080", "verbose" to true, "host" to "10.10.10.10"),
                executionMode = ExecutionMode.PROOT,
            ),
        )

        val flagAndPositionManifest = outOfOrderManifest.copy(
            parameters = listOf(
                ToolParameter(
                    id = "bad",
                    label = "Bad",
                    flag = "-p",
                    position = 1,
                    type = ParameterType.NUMBER,
                ),
            ),
        )
        assertThrows(CommandBuildException.InvalidManifestException::class.java) {
            SafeCommandBuilder.build(flagAndPositionManifest, mapOf("bad" to "80"), ExecutionMode.PROOT)
        }

        val duplicatePositionManifest = outOfOrderManifest.copy(
            parameters = listOf(
                ToolParameter(id = "first", label = "First", position = 1, type = ParameterType.TEXT),
                ToolParameter(id = "second", label = "Second", position = 1, type = ParameterType.TEXT),
            ),
        )
        assertThrows(CommandBuildException.InvalidManifestException::class.java) {
            SafeCommandBuilder.build(
                duplicatePositionManifest,
                mapOf("first" to "a", "second" to "b"),
                ExecutionMode.PROOT,
            )
        }

        val zeroPositionManifest = outOfOrderManifest.copy(
            parameters = listOf(
                ToolParameter(id = "zero", label = "Zero", position = 0, type = ParameterType.TEXT),
            ),
        )
        assertThrows(CommandBuildException.InvalidManifestException::class.java) {
            SafeCommandBuilder.build(zeroPositionManifest, mapOf("zero" to "a"), ExecutionMode.PROOT)
        }

        val toggleWithPositionManifest = outOfOrderManifest.copy(
            parameters = listOf(
                ToolParameter(id = "flagless_toggle", label = "Toggle", position = 1, type = ParameterType.TOGGLE),
            ),
        )
        assertThrows(CommandBuildException.InvalidManifestException::class.java) {
            SafeCommandBuilder.build(
                toggleWithPositionManifest,
                mapOf("flagless_toggle" to true),
                ExecutionMode.PROOT,
            )
        }
    }

    @Test
    fun netcatConnectModeRejectsBlankTargetWhenListenModeOff() {
        val netcatManifest = repository.loadManifest("netcat")

        val plainEx = assertThrows(CommandBuildException.MissingRequiredParameterException::class.java) {
            SafeCommandBuilder.build(
                manifest = netcatManifest,
                values = mapOf("port" to "80"),
                executionMode = ExecutionMode.PROOT,
            )
        }
        assertEquals("target", plainEx.parameterId)
        assertTrue(
            "Expected error message to mention 'Listen Mode', got: ${plainEx.message}",
            plainEx.message?.contains("Listen Mode") == true,
        )

        val tcpCheckPreset = netcatManifest.presets.first { it.id == "tcp_port_check" }
        val presetEx = assertThrows(CommandBuildException.MissingRequiredParameterException::class.java) {
            SafeCommandBuilder.buildFromPreset(
                manifest = netcatManifest,
                preset = tcpCheckPreset,
                overrides = emptyMap(),
                executionMode = ExecutionMode.PROOT,
            )
        }
        assertEquals("target", presetEx.parameterId)
        assertTrue(
            "Expected error message to mention 'Listen Mode', got: ${presetEx.message}",
            presetEx.message?.contains("Listen Mode") == true,
        )
    }

    @Test
    fun netcatListenModeAllowsBlankTarget() {
        val netcatManifest = repository.loadManifest("netcat")
        val listenerPreset = netcatManifest.presets.first { it.id == "listener_4444" }

        val argv = SafeCommandBuilder.buildFromPreset(
            manifest = netcatManifest,
            preset = listenerPreset,
            overrides = mapOf("target" to ""),
            executionMode = ExecutionMode.PROOT,
        )
        assertEquals(listOf("nc", "-l", "-v", "4444"), argv)
    }

    @Test
    fun requiredUnlessRejectsInvalidManifestDefinitions() {
        val baseManifest = ToolManifest(
            id = "req-unless-demo",
            name = "RequiredUnless Demo",
            category = ModuleCategory.NETWORK,
            binary = "demo",
            installSource = InstallSource.ALPINE_APK,
            estimatedSizeMb = 1.0,
            guidePath = "guides/demo.md",
            legal = TEST_LEGAL,
            parameters = emptyList(),
        )

        // Self-reference in required_unless
        val selfRefManifest = baseManifest.copy(
            parameters = listOf(
                ToolParameter(
                    id = "target",
                    label = "Target",
                    type = ParameterType.TEXT,
                    requiredUnless = listOf("target"),
                ),
            ),
        )
        assertThrows(CommandBuildException.InvalidManifestException::class.java) {
            SafeCommandBuilder.build(selfRefManifest, mapOf("target" to "10.10.10.10"), ExecutionMode.PROOT)
        }

        // Unknown parameter ID in required_unless
        val unknownRefManifest = baseManifest.copy(
            parameters = listOf(
                ToolParameter(
                    id = "target",
                    label = "Target",
                    type = ParameterType.TEXT,
                    requiredUnless = listOf("does_not_exist"),
                ),
            ),
        )
        assertThrows(CommandBuildException.InvalidManifestException::class.java) {
            SafeCommandBuilder.build(unknownRefManifest, mapOf("target" to "10.10.10.10"), ExecutionMode.PROOT)
        }

        // Combining required=true and required_unless
        val bothRequiredManifest = baseManifest.copy(
            parameters = listOf(
                ToolParameter(
                    id = "listen_mode",
                    label = "Listen Mode",
                    flag = "-l",
                    type = ParameterType.TOGGLE,
                ),
                ToolParameter(
                    id = "target",
                    label = "Target",
                    type = ParameterType.TEXT,
                    required = true,
                    requiredUnless = listOf("listen_mode"),
                ),
            ),
        )
        assertThrows(CommandBuildException.InvalidManifestException::class.java) {
            SafeCommandBuilder.build(bothRequiredManifest, mapOf("target" to "10.10.10.10"), ExecutionMode.PROOT)
        }
    }

    @Test
    fun johnWordlistAndFormatUseEqualsSeparatorWithPositionalHashFile() {
        val johnManifest = repository.loadManifest("john")

        val argv = SafeCommandBuilder.build(
            manifest = johnManifest,
            values = mapOf(
                "hash_file" to "/work/.ephemeral/john/md5.txt",
                "wordlist" to "/work/wordlists/user/10k-most-common.txt",
                "format" to "Raw-MD5",
            ),
            executionMode = ExecutionMode.PROOT,
        )
        assertEquals(
            listOf(
                "john",
                "--wordlist=/work/wordlists/user/10k-most-common.txt",
                "--format=Raw-MD5",
                "/work/.ephemeral/john/md5.txt",
            ),
            argv,
        )
    }

    @Test
    fun johnPresetsAndModeConflictsEnforceMutualExclusion() {
        val johnManifest = repository.loadManifest("john")
        val hashFile = "/work/.ephemeral/john/md5.txt"
        val defaultWordlist = "/usr/share/wordlists/ctf-mini-wordlists/dirb-2.22/wordlists/common.txt"

        val wordlistPreset = johnManifest.presets.first { it.id == "wordlist_crack" }
        assertEquals(
            listOf("john", "--wordlist=$defaultWordlist", hashFile),
            SafeCommandBuilder.buildFromPreset(
                manifest = johnManifest,
                preset = wordlistPreset,
                overrides = mapOf("hash_file" to hashFile),
                executionMode = ExecutionMode.PROOT,
            ),
        )

        val md5Preset = johnManifest.presets.first { it.id == "md5_wordlist_crack" }
        val expectedMd5Format = md5Preset.values.getValue("format").content
        assertEquals(
            listOf("john", "--wordlist=$defaultWordlist", "--format=$expectedMd5Format", hashFile),
            SafeCommandBuilder.buildFromPreset(
                manifest = johnManifest,
                preset = md5Preset,
                overrides = mapOf("hash_file" to hashFile),
                executionMode = ExecutionMode.PROOT,
            ),
        )

        val showPreset = johnManifest.presets.first { it.id == "show_results" }
        assertEquals(
            listOf("john", "--show", hashFile),
            SafeCommandBuilder.buildFromPreset(
                manifest = johnManifest,
                preset = showPreset,
                overrides = mapOf("hash_file" to hashFile),
                executionMode = ExecutionMode.PROOT,
            ),
        )
        assertEquals(
            listOf("john", "--show", "--format=Raw-MD5", hashFile),
            SafeCommandBuilder.buildFromPreset(
                manifest = johnManifest,
                preset = showPreset,
                overrides = mapOf("hash_file" to hashFile, "format" to "Raw-MD5"),
                executionMode = ExecutionMode.PROOT,
            ),
        )

        assertEquals(
            listOf("john", "--incremental", hashFile),
            SafeCommandBuilder.build(
                manifest = johnManifest,
                values = mapOf("hash_file" to hashFile, "incremental" to true),
                executionMode = ExecutionMode.PROOT,
            ),
        )

        // Mutually exclusive cracking/display modes must be rejected.
        assertThrows(CommandBuildException.ConflictingParametersException::class.java) {
            SafeCommandBuilder.build(
                manifest = johnManifest,
                values = mapOf(
                    "hash_file" to hashFile,
                    "wordlist" to defaultWordlist,
                    "incremental" to true,
                ),
                executionMode = ExecutionMode.PROOT,
            )
        }
        assertThrows(CommandBuildException.ConflictingParametersException::class.java) {
            SafeCommandBuilder.build(
                manifest = johnManifest,
                values = mapOf(
                    "hash_file" to hashFile,
                    "show_cracked" to true,
                    "wordlist" to defaultWordlist,
                ),
                executionMode = ExecutionMode.PROOT,
            )
        }
        assertThrows(CommandBuildException.ConflictingParametersException::class.java) {
            SafeCommandBuilder.build(
                manifest = johnManifest,
                values = mapOf(
                    "hash_file" to hashFile,
                    "show_cracked" to true,
                    "incremental" to true,
                ),
                executionMode = ExecutionMode.PROOT,
            )
        }
    }

    @Test
    fun valueSeparatorEqualsRejectsInvalidManifestDefinitions() {
        val baseManifest = ToolManifest(
            id = "sep-demo",
            name = "Separator Demo",
            category = ModuleCategory.PASSWORD,
            binary = "demo",
            installSource = InstallSource.ALPINE_APK,
            estimatedSizeMb = 1.0,
            guidePath = "guides/demo.md",
            legal = TEST_LEGAL,
            parameters = emptyList(),
        )

        // SELECT parameter with value_separator="=" emits a single "--opt=val" argv element.
        val selectEqualsManifest = baseManifest.copy(
            parameters = listOf(
                ToolParameter(
                    id = "opt",
                    label = "Option",
                    flag = "--opt",
                    valueSeparator = ValueSeparator.EQUALS,
                    type = ParameterType.SELECT,
                    options = listOf("val", "other"),
                ),
            ),
        )
        assertEquals(
            listOf("demo", "--opt=val"),
            SafeCommandBuilder.build(selectEqualsManifest, mapOf("opt" to "val"), ExecutionMode.PROOT),
        )

        // Missing flag
        val noFlagManifest = baseManifest.copy(
            parameters = listOf(
                ToolParameter(
                    id = "bad",
                    label = "Bad",
                    flag = null,
                    valueSeparator = ValueSeparator.EQUALS,
                    type = ParameterType.TEXT,
                ),
            ),
        )
        assertThrows(CommandBuildException.InvalidManifestException::class.java) {
            SafeCommandBuilder.build(noFlagManifest, mapOf("bad" to "x"), ExecutionMode.PROOT)
        }

        // Flag already ending with '='
        val trailingEqualsFlagManifest = baseManifest.copy(
            parameters = listOf(
                ToolParameter(
                    id = "bad",
                    label = "Bad",
                    flag = "--format=",
                    valueSeparator = ValueSeparator.EQUALS,
                    type = ParameterType.TEXT,
                ),
            ),
        )
        assertThrows(CommandBuildException.InvalidManifestException::class.java) {
            SafeCommandBuilder.build(trailingEqualsFlagManifest, mapOf("bad" to "raw-md5"), ExecutionMode.PROOT)
        }

        // TOGGLE with value_separator="="
        val toggleEqualsManifest = baseManifest.copy(
            parameters = listOf(
                ToolParameter(
                    id = "bad",
                    label = "Bad",
                    flag = "--show",
                    valueSeparator = ValueSeparator.EQUALS,
                    type = ParameterType.TOGGLE,
                ),
            ),
        )
        assertThrows(CommandBuildException.InvalidManifestException::class.java) {
            SafeCommandBuilder.build(toggleEqualsManifest, mapOf("bad" to true), ExecutionMode.PROOT)
        }

        // Positional parameter with value_separator="="
        val positionalEqualsManifest = baseManifest.copy(
            parameters = listOf(
                ToolParameter(
                    id = "bad",
                    label = "Bad",
                    flag = "--file",
                    valueSeparator = ValueSeparator.EQUALS,
                    position = 1,
                    type = ParameterType.TEXT,
                ),
            ),
        )
        assertThrows(CommandBuildException.InvalidManifestException::class.java) {
            SafeCommandBuilder.build(positionalEqualsManifest, mapOf("bad" to "a"), ExecutionMode.PROOT)
        }
    }

    @Test
    fun deserializesModuleTypeResourceWithoutBinaryAndRefusesExecution() {
        // Default module_type when omitted in JSON must be ModuleType.TOOL.
        assertEquals(ModuleType.TOOL, nmapManifest.moduleType)
        assertEquals("nmap", nmapManifest.binary)

        // Real ctf-mini-wordlists resource pack omits binary and must deserialize as ModuleType.RESOURCE.
        val resourceManifest = repository.loadManifest("ctf-mini-wordlists")
        assertEquals(ModuleType.RESOURCE, resourceManifest.moduleType)
        assertNull(resourceManifest.binary)
        assertTrue(resourceManifest.parameters.isEmpty())
        assertTrue(resourceManifest.presets.isEmpty())

        // SafeCommandBuilder must refuse executing any ModuleType.RESOURCE manifest.
        assertThrows(CommandBuildException.InvalidManifestException::class.java) {
            SafeCommandBuilder.build(
                manifest = resourceManifest,
                values = emptyMap(),
                executionMode = ExecutionMode.PROOT,
            )
        }

        // Executable TOOL manifest with null/blank binary must also be rejected.
        val missingBinaryTool = nmapManifest.copy(binary = null)
        assertThrows(CommandBuildException.InvalidManifestException::class.java) {
            SafeCommandBuilder.build(
                manifest = missingBinaryTool,
                values = mapOf("target" to "10.10.10.10"),
                executionMode = ExecutionMode.PROOT,
            )
        }
    }

    @Test
    fun netcatForceIpv4FlagWorksInConnectAndListenModes() {
        val netcatManifest = repository.loadManifest("netcat")
        val tcpCheckPreset = netcatManifest.presets.first { it.id == "tcp_port_check" }
        val listenerPreset = netcatManifest.presets.first { it.id == "listener_4444" }

        val connectArgv = SafeCommandBuilder.buildFromPreset(
            manifest = netcatManifest,
            preset = tcpCheckPreset,
            overrides = mapOf("target" to "scanme.nmap.org", "force_ipv4" to true),
            executionMode = ExecutionMode.PROOT,
        )
        assertEquals(
            listOf("nc", "-z", "-v", "-4", "-w", "3", "scanme.nmap.org", "80"),
            connectArgv,
        )

        val listenArgv = SafeCommandBuilder.buildFromPreset(
            manifest = netcatManifest,
            preset = listenerPreset,
            overrides = mapOf("force_ipv4" to true),
            executionMode = ExecutionMode.PROOT,
        )
        assertEquals(
            listOf("nc", "-l", "-v", "-4", "4444"),
            listenArgv,
        )
    }

    @Test
    fun johnEnableRulesRequiresWordlistAndConflictsWithIncrementalAndShow() {
        val johnManifest = repository.loadManifest("john")
        val hashFile = "/work/.ephemeral/john/md5.txt"
        val wordlist = "/work/wordlists/user/10k-most-common.txt"

        val argv = SafeCommandBuilder.build(
            manifest = johnManifest,
            values = mapOf(
                "hash_file" to hashFile,
                "wordlist" to wordlist,
                "enable_rules" to true,
                "format" to "Raw-MD5",
            ),
            executionMode = ExecutionMode.PROOT,
        )
        assertEquals(
            listOf(
                "john",
                "--wordlist=/work/wordlists/user/10k-most-common.txt",
                "--rules",
                "--format=Raw-MD5",
                "/work/.ephemeral/john/md5.txt",
            ),
            argv,
        )

        // --rules without wordlist must throw MissingRequiredParameterException for wordlist.
        val missingEx = assertThrows(CommandBuildException.MissingRequiredParameterException::class.java) {
            SafeCommandBuilder.build(
                manifest = johnManifest,
                values = mapOf(
                    "hash_file" to hashFile,
                    "enable_rules" to true,
                ),
                executionMode = ExecutionMode.PROOT,
            )
        }
        assertEquals("wordlist", missingEx.parameterId)
        assertTrue(missingEx.message?.contains("Wordlist") == true)

        // --rules conflicts with --incremental and --show.
        assertThrows(CommandBuildException.ConflictingParametersException::class.java) {
            SafeCommandBuilder.build(
                manifest = johnManifest,
                values = mapOf(
                    "hash_file" to hashFile,
                    "wordlist" to wordlist,
                    "enable_rules" to true,
                    "incremental" to true,
                ),
                executionMode = ExecutionMode.PROOT,
            )
        }
        assertThrows(CommandBuildException.ConflictingParametersException::class.java) {
            SafeCommandBuilder.build(
                manifest = johnManifest,
                values = mapOf(
                    "hash_file" to hashFile,
                    "enable_rules" to true,
                    "show_cracked" to true,
                ),
                executionMode = ExecutionMode.PROOT,
            )
        }

        // Invalid requires_params manifest definitions must throw InvalidManifestException.
        val baseManifest = ToolManifest(
            id = "req-params-demo",
            name = "RequiresParams Demo",
            category = ModuleCategory.PASSWORD,
            binary = "demo",
            installSource = InstallSource.ALPINE_APK,
            estimatedSizeMb = 1.0,
            guidePath = "guides/demo.md",
            legal = TEST_LEGAL,
            parameters = emptyList(),
        )
        assertThrows(CommandBuildException.InvalidManifestException::class.java) {
            SafeCommandBuilder.build(
                baseManifest.copy(
                    parameters = listOf(
                        ToolParameter(
                            id = "a",
                            label = "A",
                            flag = "-a",
                            type = ParameterType.TOGGLE,
                            requiresParams = listOf("a"),
                        ),
                    ),
                ),
                mapOf("a" to true),
                ExecutionMode.PROOT,
            )
        }
        assertThrows(CommandBuildException.InvalidManifestException::class.java) {
            SafeCommandBuilder.build(
                baseManifest.copy(
                    parameters = listOf(
                        ToolParameter(
                            id = "a",
                            label = "A",
                            flag = "-a",
                            type = ParameterType.TOGGLE,
                            requiresParams = listOf("unknown_param"),
                        ),
                    ),
                ),
                mapOf("a" to true),
                ExecutionMode.PROOT,
            )
        }
        assertThrows(CommandBuildException.InvalidManifestException::class.java) {
            SafeCommandBuilder.build(
                baseManifest.copy(
                    parameters = listOf(
                        ToolParameter(id = "b", label = "B", flag = "-b", type = ParameterType.TOGGLE),
                        ToolParameter(
                            id = "a",
                            label = "A",
                            flag = "-a",
                            type = ParameterType.TOGGLE,
                            requiresParams = listOf("b"),
                            conflictsWith = listOf("b"),
                        ),
                    ),
                ),
                mapOf("a" to true, "b" to true),
                ExecutionMode.PROOT,
            )
        }
    }

    @Test
    fun ffufVhostDiscoveryAllowsFuzzInCustomHeaderAndRejectsMissingFuzzAndCrlfInjection() {
        val ffufManifest = repository.loadManifest("ffuf")
        val defaultWordlist = "/usr/share/wordlists/ctf-mini-wordlists/dirb-2.22/wordlists/common.txt"

        // Preset vhost_discovery puts FUZZ in Host header rather than URL.
        val vhostPreset = ffufManifest.presets.first { it.id == "vhost_discovery" }
        val presetArgv = SafeCommandBuilder.buildFromPreset(
            manifest = ffufManifest,
            preset = vhostPreset,
            overrides = emptyMap(),
            executionMode = ExecutionMode.PROOT,
        )
        assertEquals(
            listOf(
                "ffuf",
                "-u",
                "https://example.com",
                "-H",
                "Host: FUZZ.example.com",
                "-w",
                defaultWordlist,
                "-t",
                "20",
            ),
            presetArgv,
        )

        // Standard directory scan with non-FUZZ Authorization header succeeds.
        val dirScanWithAuth = SafeCommandBuilder.build(
            manifest = ffufManifest,
            values = mapOf(
                "url" to "http://10.10.10.10/FUZZ",
                "custom_header" to "Authorization: Bearer token123",
                "wordlist" to defaultWordlist,
            ),
            executionMode = ExecutionMode.PROOT,
        )
        assertEquals(
            listOf(
                "ffuf",
                "-u",
                "http://10.10.10.10/FUZZ",
                "-H",
                "Authorization: Bearer token123",
                "-w",
                defaultWordlist,
            ),
            dirScanWithAuth,
        )

        // Missing FUZZ in both URL and custom_header must be rejected.
        assertThrows(CommandBuildException.InvalidInputException::class.java) {
            SafeCommandBuilder.build(
                manifest = ffufManifest,
                values = mapOf(
                    "url" to "https://example.com",
                    "custom_header" to "Authorization: Bearer token123",
                    "wordlist" to defaultWordlist,
                ),
                executionMode = ExecutionMode.PROOT,
            )
        }
        assertThrows(CommandBuildException.InvalidInputException::class.java) {
            SafeCommandBuilder.build(
                manifest = ffufManifest,
                values = mapOf(
                    "url" to "https://example.com/admin",
                    "wordlist" to defaultWordlist,
                ),
                executionMode = ExecutionMode.PROOT,
            )
        }

        // CRLF, LF, NUL, shell metachars, missing colon, bad header name, and blank header value must fail.
        val invalidHeaders = listOf(
            "Host: FUZZ.example.com\r\nX-Injected: evil",
            "Host: FUZZ.example.com\nX-Injected: evil",
            "Host: FUZZ.example.com\u0000evil",
            "Host: FUZZ.example.com; id",
            "MissingColonHeader",
            ": no-header-name",
            "Host:   ",
            "Bad Header: FUZZ.example.com",
            "-H: FUZZ.example.com",
        )
        for (badHeader in invalidHeaders) {
            assertThrows(
                "Expected invalid HTTP header '$badHeader' to be rejected",
                CommandBuildException.InvalidInputException::class.java,
            ) {
                SafeCommandBuilder.build(
                    manifest = ffufManifest,
                    values = mapOf(
                        "url" to "http://10.10.10.10/FUZZ",
                        "custom_header" to badHeader,
                        "wordlist" to defaultWordlist,
                    ),
                    executionMode = ExecutionMode.PROOT,
                )
            }
        }
    }

    @Test
    fun hydraEnforcesMutualExclusionRequiredUnlessAndHydraFormValidation() {
        val hydraManifest = repository.loadManifest("hydra")
        val wordlist = "/usr/share/wordlists/ctf-mini-wordlists/dirb-2.22/wordlists/common.txt"

        val formPreset = hydraManifest.presets.first { it.id == "http_post_form_audit" }
        val argv = SafeCommandBuilder.buildFromPreset(
            manifest = hydraManifest,
            preset = formPreset,
            overrides = mapOf("target" to "10.10.10.10"),
            executionMode = ExecutionMode.PROOT,
        )
        assertEquals(
            listOf(
                "hydra",
                "-l",
                "admin",
                "-P",
                wordlist,
                "-t",
                "4",
                "-f",
                "-w",
                "10",
                "10.10.10.10",
                "http-post-form",
                "/login:user=^USER^&pass=^PASS^:F=Invalid",
            ),
            argv,
        )

        // Symmetric -l/-L and -p/-P conflicts
        assertThrows(CommandBuildException.ConflictingParametersException::class.java) {
            SafeCommandBuilder.build(
                manifest = hydraManifest,
                values = mapOf(
                    "username" to "admin",
                    "username_list" to wordlist,
                    "password" to "pass",
                    "target" to "10.10.10.10",
                    "service" to "ssh",
                ),
                executionMode = ExecutionMode.PROOT,
            )
        }
        assertThrows(CommandBuildException.ConflictingParametersException::class.java) {
            SafeCommandBuilder.build(
                manifest = hydraManifest,
                values = mapOf(
                    "username" to "admin",
                    "password" to "pass",
                    "password_list" to wordlist,
                    "target" to "10.10.10.10",
                    "service" to "ssh",
                ),
                executionMode = ExecutionMode.PROOT,
            )
        }

        // Missing both username/username_list or both password/password_list
        assertThrows(CommandBuildException.MissingRequiredParameterException::class.java) {
            SafeCommandBuilder.build(
                manifest = hydraManifest,
                values = mapOf(
                    "password" to "pass",
                    "target" to "10.10.10.10",
                    "service" to "ssh",
                ),
                executionMode = ExecutionMode.PROOT,
            )
        }
        assertThrows(CommandBuildException.MissingRequiredParameterException::class.java) {
            SafeCommandBuilder.build(
                manifest = hydraManifest,
                values = mapOf(
                    "username" to "admin",
                    "target" to "10.10.10.10",
                    "service" to "ssh",
                ),
                executionMode = ExecutionMode.PROOT,
            )
        }

        // Reject '&&' injection inside hydra_form service_args
        assertThrows(CommandBuildException.InvalidInputException::class.java) {
            SafeCommandBuilder.build(
                manifest = hydraManifest,
                values = mapOf(
                    "username" to "admin",
                    "password" to "pass",
                    "target" to "10.10.10.10",
                    "service" to "http-post-form",
                    "service_args" to "/login:user=^USER^&&id:F=Invalid",
                ),
                executionMode = ExecutionMode.PROOT,
            )
        }
    }

    @Test
    fun niktoBuildsNonInteractiveCommandWithNiktoPlBinary() {
        val niktoManifest = repository.loadManifest("nikto")
        assertEquals("nikto.pl", niktoManifest.binary)
        assertEquals(true, niktoManifest.parameters.first { it.id == "no_interactive" }.defaultValue?.booleanOrNull)
        assertEquals("no", niktoManifest.parameters.first { it.id == "ask_updates" }.defaultValue?.content)
        assertEquals(false, niktoManifest.parameters.first { it.id == "no_lookup" }.defaultValue?.booleanOrNull)

        // Both presets with a hostname target must NOT emit -nolookup.
        val quickPreset = niktoManifest.presets.first { it.id == "quick_web_audit" }
        val quickArgv = SafeCommandBuilder.buildFromPreset(
            manifest = niktoManifest,
            preset = quickPreset,
            overrides = mapOf("target" to "testphp.vulnweb.com"),
            executionMode = ExecutionMode.PROOT,
        )
        assertEquals(
            listOf(
                "nikto.pl",
                "-h",
                "testphp.vulnweb.com",
                "-maxtime",
                "120s",
                "-Tuning",
                "123b",
                "-nointeractive",
                "-ask",
                "no",
            ),
            quickArgv,
        )
        assertTrue("-nolookup" !in quickArgv)

        val httpsPreset = niktoManifest.presets.first { it.id == "https_header_misconfig" }
        val httpsArgv = SafeCommandBuilder.buildFromPreset(
            manifest = niktoManifest,
            preset = httpsPreset,
            overrides = mapOf("target" to "testphp.vulnweb.com"),
            executionMode = ExecutionMode.PROOT,
        )
        assertEquals(
            listOf(
                "nikto.pl",
                "-h",
                "testphp.vulnweb.com",
                "-p",
                "443",
                "-ssl",
                "-maxtime",
                "120s",
                "-Tuning",
                "2",
                "-nointeractive",
                "-ask",
                "no",
            ),
            httpsArgv,
        )
        assertTrue("-nolookup" !in httpsArgv)

        // Explicit opt-in no_lookup = true with a raw IP address still emits -nolookup cleanly.
        val ipNoLookupArgv = SafeCommandBuilder.buildFromPreset(
            manifest = niktoManifest,
            preset = quickPreset,
            overrides = mapOf("target" to "10.10.10.10", "no_lookup" to true),
            executionMode = ExecutionMode.PROOT,
        )
        assertEquals(
            listOf(
                "nikto.pl",
                "-h",
                "10.10.10.10",
                "-maxtime",
                "120s",
                "-nolookup",
                "-Tuning",
                "123b",
                "-nointeractive",
                "-ask",
                "no",
            ),
            ipNoLookupArgv,
        )
    }

    @Test
    fun aircrackNgBuildsPositionalCaptureWithMacValidation() {
        val aircrackManifest = repository.loadManifest("aircrack-ng")
        val wordlist = "/usr/share/wordlists/ctf-mini-wordlists/dirb-2.22/wordlists/common.txt"

        val argv = SafeCommandBuilder.build(
            manifest = aircrackManifest,
            values = mapOf(
                "capture_file" to "/work/handshake.cap",
                "wordlist" to wordlist,
                "bssid" to "AA:BB:CC:DD:EE:FF",
                "cpu_threads" to 2,
            ),
            executionMode = ExecutionMode.PROOT,
        )
        assertEquals(
            listOf(
                "aircrack-ng",
                "-w",
                wordlist,
                "-b",
                "AA:BB:CC:DD:EE:FF",
                "-p",
                "2",
                "/work/handshake.cap",
            ),
            argv,
        )

        for (badMac in listOf("AA-BB-CC-DD-EE-FF", "ZZ:BB:CC:DD:EE:FF", "AA:BB:CC:DD:EE")) {
            assertThrows(
                "Expected invalid MAC '$badMac' to be rejected",
                CommandBuildException.InvalidInputException::class.java,
            ) {
                SafeCommandBuilder.build(
                    manifest = aircrackManifest,
                    values = mapOf(
                        "capture_file" to "/work/handshake.cap",
                        "bssid" to badMac,
                    ),
                    executionMode = ExecutionMode.PROOT,
                )
            }
        }
    }

    @Test
    fun sslscanUsesEqualsTimeoutHostPortAndStarttlsFlags() {
        val sslscanManifest = repository.loadManifest("sslscan")

        val argv = SafeCommandBuilder.build(
            manifest = sslscanManifest,
            values = mapOf(
                "target" to "example.com:8443",
                "force_ipv4" to true,
                "show_certificate" to true,
                "no_colour" to true,
                "connect_timeout" to 5,
                "starttls" to "--starttls-smtp",
            ),
            executionMode = ExecutionMode.PROOT,
        )
        assertEquals(
            listOf(
                "sslscan",
                "--ipv4",
                "--show-certificate",
                "--no-colour",
                "--connect-timeout=5",
                "--starttls-smtp",
                "example.com:8443",
            ),
            argv,
        )

        // Bracketed IPv6 with port is also valid
        val ipv6Argv = SafeCommandBuilder.build(
            manifest = sslscanManifest,
            values = mapOf("target" to "[2001:db8::1]:8443", "no_colour" to true),
            executionMode = ExecutionMode.PROOT,
        )
        assertEquals(listOf("sslscan", "--no-colour", "[2001:db8::1]:8443"), ipv6Argv)

        // Out-of-range port rejected
        assertThrows(CommandBuildException.InvalidInputException::class.java) {
            SafeCommandBuilder.build(
                manifest = sslscanManifest,
                values = mapOf("target" to "example.com:99999"),
                executionMode = ExecutionMode.PROOT,
            )
        }
    }

    @Test
    fun tcpdumpSupportsRootlessPcapEnforcesRootForLiveCaptureAndPassesBpfAsSingleArgvToken() {
        val tcpdumpManifest = repository.loadManifest("tcpdump")

        // Rootless offline PCAP inspection with BPF expression as single argv element
        val pcapArgv = SafeCommandBuilder.build(
            manifest = tcpdumpManifest,
            values = mapOf(
                "read_file" to "/work/capture.pcap",
                "numeric_output" to true,
                "packet_count" to 50,
                "bpf_filter" to "tcp and port 443",
            ),
            executionMode = ExecutionMode.PROOT,
        )
        assertEquals(
            listOf("tcpdump", "-r", "/work/capture.pcap", "-n", "-c", "50", "tcp and port 443"),
            pcapArgv,
        )

        // Live capture (-i any) rejected in PROOT and allowed in ROOT
        assertThrows(CommandBuildException.RootRequiredException::class.java) {
            SafeCommandBuilder.build(
                manifest = tcpdumpManifest,
                values = mapOf("interface_name" to "any", "numeric_output" to true, "packet_count" to 50),
                executionMode = ExecutionMode.PROOT,
            )
        }
        val liveArgv = SafeCommandBuilder.build(
            manifest = tcpdumpManifest,
            values = mapOf("interface_name" to "any", "numeric_output" to true, "packet_count" to 50),
            executionMode = ExecutionMode.ROOT,
        )
        assertEquals(listOf("tcpdump", "-i", "any", "-n", "-c", "50"), liveArgv)

        // Combining -r and -i must throw ConflictingParametersException
        assertThrows(CommandBuildException.ConflictingParametersException::class.java) {
            SafeCommandBuilder.build(
                manifest = tcpdumpManifest,
                values = mapOf("read_file" to "/work/capture.pcap", "interface_name" to "any"),
                executionMode = ExecutionMode.ROOT,
            )
        }

        // Omitting both -r and -i must throw MissingRequiredParameterException
        assertThrows(CommandBuildException.MissingRequiredParameterException::class.java) {
            SafeCommandBuilder.build(
                manifest = tcpdumpManifest,
                values = mapOf("numeric_output" to true, "packet_count" to 50),
                executionMode = ExecutionMode.PROOT,
            )
        }
    }

    @Test
    fun subfinderSupportsDomainOrDomainListAndEnforcesMutualExclusion() {
        val subfinderManifest = repository.loadManifest("subfinder")
        val passivePreset = subfinderManifest.presets.first { it.id == "passive_subdomain_discovery" }

        val argv = SafeCommandBuilder.buildFromPreset(
            manifest = subfinderManifest,
            preset = passivePreset,
            overrides = mapOf("domain" to "example.com"),
            executionMode = ExecutionMode.PROOT,
        )
        assertEquals(
            listOf("subfinder", "-d", "example.com", "-nc", "-timeout", "30", "-max-time", "5", "-t", "10"),
            argv,
        )

        val listArgv = SafeCommandBuilder.build(
            manifest = subfinderManifest,
            values = mapOf(
                "domain_list" to "/work/domains.txt",
                "silent" to true,
                "no_color" to true,
            ),
            executionMode = ExecutionMode.PROOT,
        )
        assertEquals(listOf("subfinder", "-dL", "/work/domains.txt", "-silent", "-nc"), listArgv)

        // Combining -d and -dL must throw ConflictingParametersException
        assertThrows(CommandBuildException.ConflictingParametersException::class.java) {
            SafeCommandBuilder.build(
                manifest = subfinderManifest,
                values = mapOf("domain" to "example.com", "domain_list" to "/work/domains.txt"),
                executionMode = ExecutionMode.PROOT,
            )
        }

        // Omitting both -d and -dL must throw MissingRequiredParameterException
        assertThrows(CommandBuildException.MissingRequiredParameterException::class.java) {
            SafeCommandBuilder.build(
                manifest = subfinderManifest,
                values = mapOf("no_color" to true),
                executionMode = ExecutionMode.PROOT,
            )
        }
    }

    @Test
    fun searchsploitBuildsQueryCveAndEdbIdCommandsAndNormalizesCveId() {
        val searchsploitManifest = repository.loadManifest("searchsploit")
        assertEquals(InstallSource.PYTHON_DATASET, searchsploitManifest.installSource)

        val queryPreset = searchsploitManifest.presets.first { it.id == "search_service_version" }
        assertEquals(
            listOf("pocketsec-searchsploit", "--query", "openssh 7", "--limit", "30", "--www"),
            SafeCommandBuilder.buildFromPreset(
                manifest = searchsploitManifest,
                preset = queryPreset,
                overrides = emptyMap(),
                executionMode = ExecutionMode.PROOT,
            ),
        )

        // Lowercase CVE input must be normalized to uppercase CVE-YYYY-NNNN.
        val cvePreset = searchsploitManifest.presets.first { it.id == "lookup_by_cve" }
        assertEquals(
            listOf("pocketsec-searchsploit", "--cve", "CVE-2021-44228", "--limit", "30", "--www"),
            SafeCommandBuilder.buildFromPreset(
                manifest = searchsploitManifest,
                preset = cvePreset,
                overrides = mapOf("cve" to "cve-2021-44228"),
                executionMode = ExecutionMode.PROOT,
            ),
        )

        // Exact EDB ID lookup
        assertEquals(
            listOf("pocketsec-searchsploit", "--edb-id", "50383"),
            SafeCommandBuilder.build(
                manifest = searchsploitManifest,
                values = mapOf("edb_id" to 50383),
                executionMode = ExecutionMode.PROOT,
            ),
        )

        // Conflicts: edb_id conflicts with query and cve
        assertThrows(CommandBuildException.ConflictingParametersException::class.java) {
            SafeCommandBuilder.build(
                manifest = searchsploitManifest,
                values = mapOf("edb_id" to 50383, "query" to "openssh"),
                executionMode = ExecutionMode.PROOT,
            )
        }
        assertThrows(CommandBuildException.ConflictingParametersException::class.java) {
            SafeCommandBuilder.build(
                manifest = searchsploitManifest,
                values = mapOf("edb_id" to 50383, "cve" to "CVE-2021-44228"),
                executionMode = ExecutionMode.PROOT,
            )
        }

        // Omitting query, cve, and edb_id must fail with MissingRequiredParameterException
        assertThrows(CommandBuildException.MissingRequiredParameterException::class.java) {
            SafeCommandBuilder.build(
                manifest = searchsploitManifest,
                values = mapOf("limit" to 10, "show_urls" to true),
                executionMode = ExecutionMode.PROOT,
            )
        }

        // Malformed CVE IDs must fail with InvalidInputException
        for (badCve in listOf("CVE-2021", "2021-44228", "CVE-2021-44228;id", "CVE-2021-12345678")) {
            assertThrows(
                "Expected invalid CVE '$badCve' to be rejected",
                CommandBuildException.InvalidInputException::class.java,
            ) {
                SafeCommandBuilder.build(
                    manifest = searchsploitManifest,
                    values = mapOf("cve" to badCve),
                    executionMode = ExecutionMode.PROOT,
                )
            }
        }
    }

    private class FileAssetReader(private val rootDir: File) : AssetReader {
        override fun readText(assetPath: String): String {
            return File(rootDir, assetPath).readText(Charsets.UTF_8)
        }
    }

    private companion object {
        val TEST_LEGAL = ModuleLegal(
            licenseSpdx = "MIT",
            upstreamUrl = "https://example.org/upstream",
            licenseUrl = "https://example.org/license",
            distribution = LegalDistribution.RUNTIME_DOWNLOAD,
        )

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
