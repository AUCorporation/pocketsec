package com.aucorp.pocketsec.data

import com.aucorp.pocketsec.core.ExecutionMode
import com.aucorp.pocketsec.domain.CommandBuildException
import com.aucorp.pocketsec.domain.SafeCommandBuilder
import com.aucorp.pocketsec.domain.model.ExplorerMode
import com.aucorp.pocketsec.domain.model.InputFormat
import com.aucorp.pocketsec.domain.model.LegalDistribution
import com.aucorp.pocketsec.domain.model.ModuleType
import com.aucorp.pocketsec.domain.model.ResourceImpact
import com.aucorp.pocketsec.domain.model.ToolExecutionMode
import com.aucorp.pocketsec.domain.model.ToolManifest
import com.aucorp.pocketsec.domain.validator.InputValidator
import kotlinx.serialization.json.booleanOrNull
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.File

class CatalogRepositoryTest {

    private lateinit var repository: CatalogRepository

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
    }

    @Test
    fun loadsAll30ManifestsGuidesAndBuildsEveryPresetSafely(): Unit {
        val index = repository.loadIndex()
        assertEquals(1, index.schemaVersion)
        assertEquals("Expected all 30 modules in index.json", 30, index.modules.size)

        var totalPresetsValidated = 0
        var toolCount = 0
        var resourceCount = 0
        val loadedById = LinkedHashMap<String, ToolManifest>(30)
        for (entry in index.modules) {
            val manifest = repository.loadManifest(entry.id)
            loadedById[manifest.id] = manifest
            assertEquals(entry.id, manifest.id)
            assertEquals(entry.name, manifest.name)
            assertEquals(entry.category, manifest.category)
            assertEquals(entry.moduleType, manifest.moduleType)

            assertTrue(
                "Manifest '${manifest.id}' must define non-blank legal.license_spdx",
                manifest.legal.licenseSpdx.isNotBlank(),
            )
            assertEquals(
                "Manifest '${manifest.id}' must use runtime_download legal distribution",
                LegalDistribution.RUNTIME_DOWNLOAD,
                manifest.legal.distribution,
            )
            assertTrue(
                "Manifest '${manifest.id}' legal.upstream_url must start with https://",
                manifest.legal.upstreamUrl.startsWith("https://"),
            )
            assertTrue(
                "Manifest '${manifest.id}' legal.license_url must start with https://",
                manifest.legal.licenseUrl.startsWith("https://"),
            )

            val guide = repository.loadGuide(manifest.guidePath)
            assertTrue("Guide for '${manifest.id}' must not be blank", guide.isNotBlank())

            if (manifest.moduleType == ModuleType.RESOURCE) {
                resourceCount += 1
                assertNull("Resource manifest '${manifest.id}' must not define binary", manifest.binary)
                assertTrue("Resource manifest '${manifest.id}' must not define parameters", manifest.parameters.isEmpty())
                assertTrue("Resource manifest '${manifest.id}' must not define presets", manifest.presets.isEmpty())
                assertThrows(CommandBuildException.InvalidManifestException::class.java) {
                    SafeCommandBuilder.build(
                        manifest = manifest,
                        values = emptyMap(),
                        executionMode = ExecutionMode.PROOT,
                    )
                }
                continue
            }

            toolCount += 1
            assertTrue(
                "Tool manifest '${manifest.id}' must define a non-blank binary",
                !manifest.binary.isNullOrBlank(),
            )
            assertTrue(
                "Manifest '${manifest.id}' must define at least one preset",
                manifest.presets.isNotEmpty(),
            )
            assertTrue(
                "Manifest '${manifest.id}' must define at least one output_tip",
                manifest.outputTips.isNotEmpty(),
            )

            for (preset in manifest.presets) {
                val activePresetKeys = preset.values.filterValues { value ->
                    val boolVal = value.booleanOrNull
                    if (boolVal != null) boolVal else value.content.isNotBlank()
                }.keys
                val presetRequiresRoot = activePresetKeys.any { paramId ->
                    manifest.parameters.firstOrNull { it.id == paramId }?.requiresRoot == true
                }
                val mode = if (presetRequiresRoot) ExecutionMode.ROOT else ExecutionMode.PROOT
                val overrides = buildRequiredOverrides(manifest, activePresetKeys, preset.values)

                val argv = SafeCommandBuilder.buildFromPreset(
                    manifest = manifest,
                    preset = preset,
                    overrides = overrides,
                    executionMode = mode,
                )
                assertTrue("Expected non-empty argv for ${manifest.id}/${preset.id}", argv.isNotEmpty())
                assertEquals(manifest.binary, argv.first())
                totalPresetsValidated += 1
            }
        }

        assertEquals("Expected 28 executable tools in catalog", 28, toolCount)
        assertEquals("Expected 2 non-executable resource packs in catalog", 2, resourceCount)
        assertTrue("Expected >= 58 total presets validated across 28 tools", totalPresetsValidated >= 58)

        // Verify legal.license_notes and module-level resource_impact deserialization on new modules.
        for (id in listOf("nikto", "aircrack-ng", "sslscan", "searchsploit")) {
            val notes = loadedById.getValue(id).legal.licenseNotes
            assertTrue("Expected non-blank legal.license_notes on '$id'", !notes.isNullOrBlank())
        }
        for (id in listOf("hydra", "nikto", "aircrack-ng")) {
            assertEquals(
                "Expected ResourceImpact.HIGH on '$id'",
                ResourceImpact.HIGH,
                loadedById.getValue(id).resourceImpact,
            )
        }
        for (id in listOf("sslscan", "subfinder", "searchsploit")) {
            assertEquals(
                "Expected ResourceImpact.NORMAL on '$id'",
                ResourceImpact.NORMAL,
                loadedById.getValue(id).resourceImpact,
            )
        }

        // Verify Nikto ships perl-net-ssleay for HTTPS scanning and does not default -nolookup ON.
        val nikto = loadedById.getValue("nikto")
        assertEquals(listOf("nikto", "perl-net-ssleay"), nikto.packages)
        val noLookupParam = nikto.parameters.first { it.id == "no_lookup" }
        assertEquals(false, noLookupParam.defaultValue?.booleanOrNull)
        for (preset in nikto.presets) {
            assertFalse(
                "Nikto preset '${preset.id}' must not enable no_lookup by default",
                "no_lookup" in preset.values,
            )
        }
        assertTrue(
            "Nikto license_notes must document perl-net-ssleay",
            nikto.legal.licenseNotes?.contains("perl-net-ssleay") == true,
        )

        // Verify execution_mode & explorer_mode across all 30 modules:
        // - execution_mode: ssh & penelope = INTERACTIVE; netcat, radare2, mariadb, smbclient, sqlite3, psql,
        //   sftp, redis-cli & socat = HYBRID; all other 19 = STANDARD.
        // - explorer_mode: searchsploit = CARDS; nmap = PORTS; sqlmap = GUIDED_DB; mariadb/sqlite3/psql = DB_EXPLORER;
        //   smbclient/sftp = FILE_EXPLORER; radare2 = BINARY_JSON; nuclei = NUCLEI_JSONL; other 20 = NONE.
        val interactiveIds = setOf("ssh", "penelope")
        val hybridIds = setOf(
            "netcat",
            "radare2",
            "mariadb",
            "smbclient",
            "sqlite3",
            "psql",
            "sftp",
            "redis-cli",
            "socat",
        )
        val expectedExplorerModes = mapOf(
            "searchsploit" to ExplorerMode.CARDS,
            "nmap" to ExplorerMode.PORTS,
            "sqlmap" to ExplorerMode.GUIDED_DB,
            "mariadb" to ExplorerMode.DB_EXPLORER,
            "smbclient" to ExplorerMode.FILE_EXPLORER,
            "radare2" to ExplorerMode.BINARY_JSON,
            "sqlite3" to ExplorerMode.DB_EXPLORER,
            "psql" to ExplorerMode.DB_EXPLORER,
            "sftp" to ExplorerMode.FILE_EXPLORER,
            "nuclei" to ExplorerMode.NUCLEI_JSONL,
        )
        val expectedInteractiveCapableIds = setOf(
            "ssh",
            "penelope",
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
            "nuclei",
        )

        for ((id, manifest) in loadedById) {
            val expectedExplorer = expectedExplorerModes[id] ?: ExplorerMode.NONE
            assertEquals(
                "Expected '$id' manifest to use ExplorerMode.$expectedExplorer",
                expectedExplorer,
                manifest.explorerMode,
            )

            val expectedExec = when (id) {
                in interactiveIds -> ToolExecutionMode.INTERACTIVE
                in hybridIds -> ToolExecutionMode.HYBRID
                else -> ToolExecutionMode.STANDARD
            }
            assertEquals(
                "Expected '$id' manifest to use ToolExecutionMode.$expectedExec",
                expectedExec,
                manifest.executionMode,
            )
            assertEquals(
                "Expected '$id' isHybridInteractive mismatch",
                id in hybridIds,
                manifest.isHybridInteractive,
            )
            assertEquals(
                "Expected '$id' isInteractiveCapable mismatch",
                id in expectedInteractiveCapableIds,
                manifest.isInteractiveCapable,
            )
        }
        assertEquals(
            "Expected interactive-capable catalog modules to be strictly the 15 interactive/explorer tools",
            expectedInteractiveCapableIds,
            loadedById.values.filter { it.isInteractiveCapable }.map { it.id }.toSet(),
        )
    }

    @Test
    fun loadAllManifestsReturnsAll30WithValidLegalMetadata(): Unit {
        val index = repository.loadIndex()
        val manifests = repository.loadAllManifests()

        assertEquals(30, manifests.size)
        assertEquals(index.modules.map { it.id }, manifests.map { it.id })

        for (manifest in manifests) {
            assertTrue(
                "Manifest '${manifest.id}' must define non-blank legal.license_spdx",
                manifest.legal.licenseSpdx.isNotBlank(),
            )
            assertEquals(LegalDistribution.RUNTIME_DOWNLOAD, manifest.legal.distribution)
            assertTrue(
                "Manifest '${manifest.id}' legal.upstream_url must start with https://",
                manifest.legal.upstreamUrl.startsWith("https://"),
            )
            assertTrue(
                "Manifest '${manifest.id}' legal.license_url must start with https://",
                manifest.legal.licenseUrl.startsWith("https://"),
            )
        }
    }

    @Test
    fun loadManifestRejectsInvalidLegalMetadata() {
        fun repoWithManifest(legalJson: String): CatalogRepository {
            val manifestJson = """
                {
                  "id": "demo",
                  "name": "Demo",
                  "category": "network",
                  "binary": "demo",
                  "install_source": "alpine_apk",
                  "estimated_size_mb": 1.0,
                  "guide_path": "guides/demo.md",
                  "legal": $legalJson,
                  "parameters": []
                }
            """.trimIndent()
            return CatalogRepository(
                assetReader = object : AssetReader {
                    override fun readText(assetPath: String): String = manifestJson
                }
            )
        }

        // Blank license_spdx
        assertThrows(IllegalArgumentException::class.java) {
            repoWithManifest(
                """{"license_spdx":"   ","upstream_url":"https://example.org","license_url":"https://example.org/LICENSE","distribution":"runtime_download"}"""
            ).loadManifest("demo")
        }

        // Non-HTTPS upstream_url
        assertThrows(IllegalArgumentException::class.java) {
            repoWithManifest(
                """{"license_spdx":"MIT","upstream_url":"http://example.org","license_url":"https://example.org/LICENSE","distribution":"runtime_download"}"""
            ).loadManifest("demo")
        }

        // Non-HTTPS license_url
        assertThrows(IllegalArgumentException::class.java) {
            repoWithManifest(
                """{"license_spdx":"MIT","upstream_url":"https://example.org","license_url":"http://example.org/LICENSE","distribution":"runtime_download"}"""
            ).loadManifest("demo")
        }
    }

    @Test
    fun loadManifestParsesExecutionModeAndRejectsInteractiveResource() {
        fun repoForJson(manifestJson: String): CatalogRepository = CatalogRepository(
            assetReader = object : AssetReader {
                override fun readText(assetPath: String): String = manifestJson
            }
        )

        val defaultStandard = repoForJson(
            """
            {
              "id": "demo",
              "name": "Demo",
              "category": "network",
              "binary": "demo",
              "install_source": "alpine_apk",
              "estimated_size_mb": 1.0,
              "guide_path": "guides/demo.md",
              "legal": {
                "license_spdx": "MIT",
                "upstream_url": "https://example.org",
                "license_url": "https://example.org/LICENSE",
                "distribution": "runtime_download"
              },
              "parameters": []
            }
            """.trimIndent()
        ).loadManifest("demo")
        assertEquals(ToolExecutionMode.STANDARD, defaultStandard.executionMode)
        assertEquals(ExplorerMode.NONE, defaultStandard.explorerMode)
        assertFalse(defaultStandard.isInteractiveCapable)
        assertFalse(defaultStandard.isHybridInteractive)

        val interactiveTool = repoForJson(
            """
            {
              "id": "demo",
              "name": "Demo",
              "module_type": "tool",
              "execution_mode": "interactive",
              "category": "network",
              "binary": "demo",
              "install_source": "alpine_apk",
              "estimated_size_mb": 1.0,
              "guide_path": "guides/demo.md",
              "legal": {
                "license_spdx": "MIT",
                "upstream_url": "https://example.org",
                "license_url": "https://example.org/LICENSE",
                "distribution": "runtime_download"
              },
              "parameters": []
            }
            """.trimIndent()
        ).loadManifest("demo")
        assertEquals(ToolExecutionMode.INTERACTIVE, interactiveTool.executionMode)
        assertEquals(ExplorerMode.NONE, interactiveTool.explorerMode)
        assertTrue(interactiveTool.isInteractiveCapable)
        assertFalse(interactiveTool.isHybridInteractive)

        val hybridTool = repoForJson(
            """
            {
              "id": "demo",
              "name": "Demo",
              "module_type": "tool",
              "execution_mode": "hybrid",
              "category": "network",
              "binary": "demo",
              "install_source": "alpine_apk",
              "estimated_size_mb": 1.0,
              "guide_path": "guides/demo.md",
              "legal": {
                "license_spdx": "MIT",
                "upstream_url": "https://example.org",
                "license_url": "https://example.org/LICENSE",
                "distribution": "runtime_download"
              },
              "parameters": []
            }
            """.trimIndent()
        ).loadManifest("demo")
        assertEquals(ToolExecutionMode.HYBRID, hybridTool.executionMode)
        assertEquals(ExplorerMode.NONE, hybridTool.explorerMode)
        assertTrue(hybridTool.isInteractiveCapable)
        assertTrue(hybridTool.isHybridInteractive)

        for ((rawMode, expectedMode) in listOf(
            "none" to ExplorerMode.NONE,
            "cards" to ExplorerMode.CARDS,
            "ports" to ExplorerMode.PORTS,
            "guided_db" to ExplorerMode.GUIDED_DB,
            "db_explorer" to ExplorerMode.DB_EXPLORER,
            "file_explorer" to ExplorerMode.FILE_EXPLORER,
            "binary_json" to ExplorerMode.BINARY_JSON,
            "nuclei_jsonl" to ExplorerMode.NUCLEI_JSONL,
        )) {
            val explorerTool = repoForJson(
                """
                {
                  "id": "demo",
                  "name": "Demo",
                  "module_type": "tool",
                  "execution_mode": "standard",
                  "explorer_mode": "$rawMode",
                  "category": "network",
                  "binary": "demo",
                  "install_source": "alpine_apk",
                  "estimated_size_mb": 1.0,
                  "guide_path": "guides/demo.md",
                  "legal": {
                    "license_spdx": "MIT",
                    "upstream_url": "https://example.org",
                    "license_url": "https://example.org/LICENSE",
                    "distribution": "runtime_download"
                  },
                  "parameters": []
                }
                """.trimIndent()
            ).loadManifest("demo")
            assertEquals(expectedMode, explorerTool.explorerMode)
            assertEquals(expectedMode != ExplorerMode.NONE, explorerTool.isInteractiveCapable)
        }

        // Resource packs must reject interactive, hybrid, and any non-none explorer_mode.
        for (invalidFields in listOf(
            """"execution_mode": "interactive",""",
            """"execution_mode": "hybrid",""",
            """"explorer_mode": "cards",""",
            """"explorer_mode": "ports",""",
            """"explorer_mode": "guided_db",""",
            """"explorer_mode": "db_explorer",""",
            """"explorer_mode": "file_explorer",""",
            """"explorer_mode": "binary_json",""",
            """"explorer_mode": "nuclei_jsonl",""",
        )) {
            assertThrows(
                "Expected resource pack rejection for $invalidFields",
                IllegalArgumentException::class.java,
            ) {
                repoForJson(
                    """
                    {
                      "id": "demo-pack",
                      "name": "Demo Pack",
                      "module_type": "resource",
                      $invalidFields
                      "category": "web",
                      "install_source": "wordlist_pack",
                      "estimated_size_mb": 1.0,
                      "guide_path": "guides/demo-pack.md",
                      "legal": {
                        "license_spdx": "MIT",
                        "upstream_url": "https://example.org",
                        "license_url": "https://example.org/LICENSE",
                        "distribution": "runtime_download"
                      },
                      "parameters": []
                    }
                    """.trimIndent()
                ).loadManifest("demo-pack")
            }
        }
    }

    @Test
    fun loadManifestValidatesInteractiveQuickCommandsRules(): Unit {
        fun repoForJson(manifestJson: String): CatalogRepository = CatalogRepository(
            assetReader = object : AssetReader {
                override fun readText(assetPath: String): String = manifestJson
            },
        )

        fun buildManifestJson(
            moduleType: String = "tool",
            executionMode: String = "hybrid",
            installSource: String = "alpine_apk",
            binaryField: String = """"binary": "demo",""",
            quickCommandsJson: String,
        ): String = """
            {
              "id": "demo",
              "name": "Demo",
              "module_type": "$moduleType",
              "execution_mode": "$executionMode",
              "category": "network",
              $binaryField
              "install_source": "$installSource",
              "estimated_size_mb": 1.0,
              "guide_path": "guides/demo.md",
              "legal": {
                "license_spdx": "MIT",
                "upstream_url": "https://example.org",
                "license_url": "https://example.org/LICENSE",
                "distribution": "runtime_download"
              },
              "parameters": [],
              "interactive_quick_commands": $quickCommandsJson
            }
        """.trimIndent()

        // Valid on hybrid and interactive tools, preserving trailing spaces on template commands.
        val validQuickCommands = """
            [
              {"label": "Analyze", "command": "aaa", "auto_send": true},
              {"label": "Seek", "command": "s ", "auto_send": false},
              {"label": "Use DB", "command": "USE ", "auto_send": false},
              {"label": "Change Dir", "command": "cd ", "auto_send": false}
            ]
        """.trimIndent()

        for (mode in listOf("hybrid", "interactive")) {
            val loaded = repoForJson(
                buildManifestJson(executionMode = mode, quickCommandsJson = validQuickCommands),
            ).loadManifest("demo")
            assertEquals(4, loaded.interactiveQuickCommands.size)
            assertEquals("Analyze", loaded.interactiveQuickCommands[0].label)
            assertEquals("aaa", loaded.interactiveQuickCommands[0].command)
            assertTrue(loaded.interactiveQuickCommands[0].autoSend)
            assertEquals("s ", loaded.interactiveQuickCommands[1].command)
            assertFalse(loaded.interactiveQuickCommands[1].autoSend)
            assertEquals("USE ", loaded.interactiveQuickCommands[2].command)
            assertEquals("cd ", loaded.interactiveQuickCommands[3].command)
        }

        // Rejected on standard execution_mode.
        assertThrows(IllegalArgumentException::class.java) {
            repoForJson(
                buildManifestJson(executionMode = "standard", quickCommandsJson = validQuickCommands),
            ).loadManifest("demo")
        }

        // Rejected on resource module_type.
        assertThrows(IllegalArgumentException::class.java) {
            repoForJson(
                buildManifestJson(
                    moduleType = "resource",
                    executionMode = "standard",
                    installSource = "wordlist_pack",
                    binaryField = "",
                    quickCommandsJson = validQuickCommands,
                ),
            ).loadManifest("demo")
        }

        // Rejected when > 10 items.
        val elevenCommands = (1..11).joinToString(prefix = "[", postfix = "]") { idx ->
            """{"label":"Cmd$idx","command":"cmd$idx","auto_send":true}"""
        }
        assertThrows(IllegalArgumentException::class.java) {
            repoForJson(buildManifestJson(quickCommandsJson = elevenCommands)).loadManifest("demo")
        }

        // Rejected on duplicate labels, blank/oversized labels/commands, and ASCII control chars.
        val invalidPayloads = listOf(
            // Duplicate label
            """[{"label":"Help","command":"help","auto_send":true},{"label":"Help","command":"?","auto_send":true}]""",
            // Blank label
            """[{"label":"   ","command":"ls","auto_send":true}]""",
            // Label > 24 chars
            """[{"label":"${"L".repeat(25)}","command":"ls","auto_send":true}]""",
            // Blank command
            """[{"label":"Blank","command":"   ","auto_send":false}]""",
            // Command > 80 chars
            """[{"label":"Long","command":"${"c".repeat(81)}","auto_send":true}]""",
            // Control chars in command (\n, \r, \u0000, \u001b, \u007f)
            """[{"label":"LF","command":"ls\nid","auto_send":true}]""",
            """[{"label":"CR","command":"ls\rid","auto_send":true}]""",
            """[{"label":"NUL","command":"ls\u0000id","auto_send":true}]""",
            """[{"label":"ESC","command":"ls\u001b[31m","auto_send":true}]""",
            """[{"label":"DEL","command":"ls\u007f","auto_send":true}]""",
            // Control char in label
            """[{"label":"Bad\nLabel","command":"ls","auto_send":true}]""",
        )

        for (badPayload in invalidPayloads) {
            assertThrows(
                "Expected rejection for interactive_quick_commands payload: $badPayload",
                IllegalArgumentException::class.java,
            ) {
                repoForJson(buildManifestJson(quickCommandsJson = badPayload)).loadManifest("demo")
            }
        }
    }

    private fun buildRequiredOverrides(
        manifest: ToolManifest,
        presetKeys: Set<String>,
        presetValues: Map<String, kotlinx.serialization.json.JsonPrimitive> = emptyMap(),
    ): Map<String, Any> {
        val overrides = LinkedHashMap<String, Any>()
        val activeKeys = HashSet<String>(presetKeys)
        for (param in manifest.parameters) {
            val isRequired = param.required ||
                (param.requiredUnless.isNotEmpty() && param.requiredUnless.none { it in activeKeys })
            if (!isRequired || param.id in activeKeys) continue
            if (param.conflictsWith.any { it in activeKeys }) continue
            val sampleValue: Any = when (param.id) {
                "target", "host", "list_host", "forward_host" -> "10.10.10.10"
                "target_url" -> "https://10.10.10.10"
                "template_path" -> "/work/custom.yaml"
                "severity" -> "high,critical"
                "tags" -> "cve"
                "retries" -> 1
                "url" -> if (manifest.id == "sqlmap") {
                    "http://10.10.10.10/item.php?id=1&cat=2"
                } else {
                    "http://10.10.10.10/FUZZ"
                }
                "wordlist" -> "/usr/share/wordlists/ctf-mini-wordlists/dirb-2.22/wordlists/common.txt"
                "file_path", "hash_file", "capture_file", "read_file", "db_file", "identity_file" -> "/work/sample.bin"
                "directory" -> "/usr/share/wordlists/ctf-mini-wordlists/dirb-2.22/wordlists"
                "user" -> "admin"
                "port", "forward_port" -> 8080
                else -> when (InputValidator.inferFormat(param)) {
                    InputFormat.IP_OR_HOST -> "10.10.10.10"
                    InputFormat.HOST_OR_HOST_PORT -> "example.com:443"
                    InputFormat.PORT_RANGE -> "80,443"
                    InputFormat.URL -> "https://example.com/test?a=1&b=2"
                    InputFormat.FILE_PATH -> "/work/.ephemeral/test/sample.bin"
                    InputFormat.WORDLIST_PATH -> "/work/input.txt"
                    InputFormat.NETWORK_INTERFACE -> "wlan0"
                    InputFormat.HTTP_HEADER -> "Host: FUZZ.example.com"
                    InputFormat.MAC_ADDRESS -> "AA:BB:CC:DD:EE:FF"
                    InputFormat.HYDRA_FORM -> "/login:user=^USER^&pass=^PASS^:F=Invalid"
                    InputFormat.CVE_ID -> "CVE-2021-44228"
                    InputFormat.INTEGER -> 10
                    InputFormat.GENERIC -> "sample"
                }
            }
            overrides[param.id] = sampleValue
            activeKeys.add(param.id)
        }
        if (manifest.id == "socat") {
            val mode = presetValues["mode"]?.content ?: overrides["mode"]?.toString() ?: "tcp_connect"
            if ("mode" !in activeKeys) {
                overrides["mode"] = mode
                activeKeys.add("mode")
            }
            if (mode in setOf("tcp_connect", "tls_connect", "udp_connect") && "host" !in activeKeys) {
                overrides["host"] = "10.10.10.10"
            }
            if (mode == "tcp_forward") {
                if ("forward_host" !in activeKeys) overrides["forward_host"] = "10.10.10.5"
                if ("forward_port" !in activeKeys) overrides["forward_port"] = 80
            }
        }
        return overrides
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
