package com.aucorp.pocketsec.core.explorer

import com.aucorp.pocketsec.core.ExecutionMode
import com.aucorp.pocketsec.core.execution.LogLine
import com.aucorp.pocketsec.core.execution.StreamType
import com.aucorp.pocketsec.domain.CommandBuildException
import com.aucorp.pocketsec.domain.ModuleCategory
import com.aucorp.pocketsec.domain.NucleiCommandPolicy
import com.aucorp.pocketsec.domain.NucleiRuntimeConfig
import com.aucorp.pocketsec.domain.NucleiTemplateCatalog
import com.aucorp.pocketsec.domain.NucleiTemplateCategory
import com.aucorp.pocketsec.domain.SafeCommandBuilder
import com.aucorp.pocketsec.domain.model.ExplorerMode
import com.aucorp.pocketsec.domain.model.InputFormat
import com.aucorp.pocketsec.domain.model.InstallSource
import com.aucorp.pocketsec.domain.model.LegalDistribution
import com.aucorp.pocketsec.domain.model.ModuleLegal
import com.aucorp.pocketsec.domain.model.ParameterType
import com.aucorp.pocketsec.domain.model.ToolExecutionMode
import com.aucorp.pocketsec.domain.model.ToolManifest
import com.aucorp.pocketsec.domain.model.ToolParameter
import java.io.File
import java.nio.file.Files
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class NucleiExplorerAndPolicyTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    private val nucleiManifest = ToolManifest(
        id = "nuclei",
        name = "Nuclei",
        executionMode = ToolExecutionMode.STANDARD,
        explorerMode = ExplorerMode.NUCLEI_JSONL,
        category = ModuleCategory.WEB,
        binary = "nuclei",
        installSource = InstallSource.STATIC_BINARY,
        estimatedSizeMb = 25.0,
        guidePath = "guides/nuclei.md",
        legal = ModuleLegal(
            licenseSpdx = "MIT",
            upstreamUrl = "https://github.com/projectdiscovery/nuclei",
            licenseUrl = "https://github.com/projectdiscovery/nuclei/blob/main/LICENSE.md",
            distribution = LegalDistribution.RUNTIME_DOWNLOAD,
        ),
        parameters = listOf(
            ToolParameter("target_url", "Target URL", flag = "-u", type = ParameterType.TEXT, inputFormat = InputFormat.URL, requiredUnless = listOf("target_list"), conflictsWith = listOf("target_list")),
            ToolParameter("target_list", "Target List", flag = "-l", type = ParameterType.TEXT, inputFormat = InputFormat.FILE_PATH, requiredUnless = listOf("target_url"), conflictsWith = listOf("target_url")),
            ToolParameter("template_path", "Template Path", flag = "-t", type = ParameterType.TEXT, inputFormat = InputFormat.FILE_PATH),
            ToolParameter("severity", "Severity", flag = "-severity", type = ParameterType.TEXT, inputFormat = InputFormat.GENERIC),
            ToolParameter("tags", "Tags", flag = "-tags", type = ParameterType.TEXT, inputFormat = InputFormat.GENERIC),
            ToolParameter("concurrency", "Concurrency", flag = "-c", type = ParameterType.NUMBER, inputFormat = InputFormat.INTEGER),
            ToolParameter("bulk_size", "Bulk Size", flag = "-bs", type = ParameterType.NUMBER, inputFormat = InputFormat.INTEGER),
            ToolParameter("rate_limit", "Rate Limit", flag = "-rl", type = ParameterType.NUMBER, inputFormat = InputFormat.INTEGER),
            ToolParameter("timeout", "Timeout", flag = "-timeout", type = ParameterType.NUMBER, inputFormat = InputFormat.INTEGER),
            ToolParameter("retries", "Retries", flag = "-retries", type = ParameterType.NUMBER, inputFormat = InputFormat.INTEGER),
        ),
    )

    @Test
    fun policyBuildsOfflineConstrainedArgvAndRejectsForbiddenFlagsAndUnsafePaths(): Unit {
        val argv = SafeCommandBuilder.build(
            manifest = nucleiManifest,
            values = mapOf(
                "target_url" to "https://target.lab",
                "severity" to "HIGH, critical, medium",
                "tags" to "cve,exposure",
                "concurrency" to "15",
                "bulk_size" to "12",
                "rate_limit" to "40",
                "timeout" to "8",
                "retries" to "2",
            ),
            executionMode = ExecutionMode.PROOT,
        )
        assertEquals(
            listOf(
                "nuclei",
                "-duc",
                "-nc",
                "-jsonl",
                "-u",
                "https://target.lab",
                "-t",
                NucleiCommandPolicy.DEFAULT_TEMPLATES_DIR,
                "-severity",
                "high,critical,medium",
                "-tags",
                "cve,exposure",
                "-c",
                "15",
                "-bs",
                "12",
                "-rl",
                "40",
                "-timeout",
                "8",
                "-retries",
                "2",
            ),
            argv,
        )

        // Custom /work/*.yaml template works even when nuclei-templates pack is NOT installed.
        val customArgv = NucleiCommandPolicy.buildArgv(
            manifest = nucleiManifest,
            values = mapOf(
                "target_url" to "https://target.lab",
                "template_path" to "/work/custom-check.yaml",
            ),
            executionMode = ExecutionMode.PROOT,
            templatesInstalled = false,
        )
        assertTrue("/work/custom-check.yaml" in customArgv)

        // Missing template_path when nuclei-templates is NOT installed throws actionable InvalidInputException.
        assertThrows(CommandBuildException.InvalidInputException::class.java) {
            NucleiCommandPolicy.buildArgv(
                manifest = nucleiManifest,
                values = mapOf("target_url" to "https://target.lab"),
                executionMode = ExecutionMode.PROOT,
                templatesInstalled = false,
            )
        }

        // Preset targeting /usr/share/nuclei-templates/... must be rejected when templatesInstalled=false
        // and accepted when templatesInstalled=true.
        assertThrows(CommandBuildException.InvalidInputException::class.java) {
            NucleiCommandPolicy.buildArgv(
                manifest = nucleiManifest,
                values = mapOf(
                    "target_url" to "https://target.lab",
                    "template_path" to "/usr/share/nuclei-templates/http/exposures",
                ),
                executionMode = ExecutionMode.PROOT,
                templatesInstalled = false,
            )
        }
        val presetWithPack = NucleiCommandPolicy.buildArgv(
            manifest = nucleiManifest,
            values = mapOf(
                "target_url" to "https://target.lab",
                "template_path" to "/usr/share/nuclei-templates/http/exposures",
            ),
            executionMode = ExecutionMode.PROOT,
            templatesInstalled = true,
        )
        assertTrue("/usr/share/nuclei-templates/http/exposures" in presetWithPack)

        // Unsafe template paths rejected.
        for (badPath in listOf(
            "/etc/passwd",
            "/usr/share/wordlists/common.txt",
            "/usr/share/nuclei-templates/../etc/passwd",
            "/work/not-yaml.txt",
            "/work/../etc/shadow.yaml",
            "-code",
        )) {
            assertThrows("Expected rejection for '$badPath'", CommandBuildException.InvalidInputException::class.java) {
                NucleiCommandPolicy.validateTemplatePath(badPath)
            }
        }

        // Forbidden flags rejected (exact and flag=val forms).
        for (flag in listOf("-code", "--code", "-headless", "--update", "-ut", "-config=/tmp/x", "-turl=https://evil/t.yaml", "-ud")) {
            assertThrows("Expected rejection for '$flag'", CommandBuildException.InvalidInputException::class.java) {
                NucleiCommandPolicy.rejectForbiddenFlags(listOf(flag))
            }
        }

        // Out-of-bounds limits & invalid severity/tags rejected.
        assertThrows(CommandBuildException.InvalidInputException::class.java) {
            SafeCommandBuilder.build(
                manifest = nucleiManifest,
                values = mapOf("target_url" to "https://target.lab", "concurrency" to "100"),
                executionMode = ExecutionMode.PROOT,
            )
        }
        assertThrows(CommandBuildException.InvalidInputException::class.java) {
            NucleiCommandPolicy.validateSeverity("critical,superbad")
        }
        assertThrows(CommandBuildException.InvalidInputException::class.java) {
            NucleiCommandPolicy.validateTags("valid,bad;tag")
        }
    }

    @Test
    fun jsonlParserSortsBySeveritySkipsNoiseEnforcesCapsAndGeneratesUniqueKeys(): Unit = runTest {
        val dispatcher = StandardTestDispatcher(testScheduler)
        val lines = listOf(
            LogLine(1L, StreamType.STDOUT, "[INF] Current nuclei version: v3.3.7"),
            LogLine(2L, StreamType.STDOUT, "not valid json {"),
            LogLine(
                3L,
                StreamType.STDOUT,
                """{"template-id":"tech-detect","info":{"name":"Nginx Detect","severity":"info","tags":["tech","nginx"]},"type":"http","host":"https://target.lab","matched-at":"https://target.lab/","matcher-name":"nginx"}""",
            ),
            LogLine(
                4L,
                StreamType.STDOUT,
                """{"template-id":"CVE-2024-9999","info":{"name":"Critical RCE\u0007\nInjected","severity":"critical","tags":["cve","rce"],"reference":["https://nvd.nist.gov/vuln/detail/CVE-2024-9999"]},"type":"http","host":"https://target.lab","matched-at":"https://target.lab/api","extracted-results":["uid=0(root)"],"curl-command":"curl -X GET 'https://target.lab/api'\u0000"}""",
            ),
            LogLine(
                5L,
                StreamType.STDOUT,
                """{"template-id":"exposed-env","info":{"name":"Exposed .env","severity":"high","tags":"exposure,env"},"type":"http","host":"https://target.lab","matched-at":"https://target.lab/.env"}""",
            ),
            LogLine(6L, StreamType.STDERR, "[WRN] stderr warning ignored"),
        )

        val summary = NucleiJsonlParser.parseLogLinesAsync(lines, dispatcher = dispatcher)
        assertFalse(summary.truncated)
        assertEquals(5, summary.totalLinesScanned)
        assertEquals(2, summary.invalidLinesSkipped)
        assertEquals(3, summary.findings.size)

        // Sorted CRITICAL -> HIGH -> INFO.
        assertEquals(NucleiSeverity.CRITICAL, summary.findings[0].severity)
        assertEquals("CVE-2024-9999", summary.findings[0].templateId)
        assertFalse(summary.findings[0].name.any { it.isISOControl() })
        assertFalse(summary.findings[0].curlCommand.any { it.isISOControl() })
        assertEquals(listOf("uid=0(root)"), summary.findings[0].extractedResults)
        assertEquals(listOf("https://nvd.nist.gov/vuln/detail/CVE-2024-9999"), summary.findings[0].references)

        assertEquals(NucleiSeverity.HIGH, summary.findings[1].severity)
        assertEquals(listOf("exposure", "env"), summary.findings[1].tags)

        assertEquals(NucleiSeverity.INFO, summary.findings[2].severity)

        // Collision-free virtualization keys even on identical duplicate findings.
        val dupKey0 = ExplorerVirtualizationKeys.nucleiFindingKey(0, summary.findings[0])
        val dupKey1 = ExplorerVirtualizationKeys.nucleiFindingKey(1, summary.findings[0])
        assertNotEquals(dupKey0, dupKey1)

        // OOM cap enforcement (> MAX_FINDINGS and oversized line).
        val manyLines = buildList {
            add("{" + " ".repeat(NucleiJsonlParser.MAX_LINE_CHARS + 32) + "}")
            for (i in 0 until NucleiJsonlParser.MAX_FINDINGS + 15) {
                add("""{"template-id":"tpl-$i","info":{"name":"Finding $i","severity":"low"},"matched-at":"https://target.lab/$i","host":"https://target.lab","type":"http"}""")
            }
        }
        val capped = NucleiJsonlParser.parseLines(manyLines)
        assertTrue(capped.truncated)
        assertEquals(NucleiJsonlParser.MAX_FINDINGS, capped.findings.size)
        assertEquals(1, capped.invalidLinesSkipped)
    }

    @Test
    fun templateCatalogDiscoversPopulatedCuratedCategoriesInOrderAndSkipsEmpty(): Unit = runTest {
        val rootfs = tempFolder.newFolder("rootfs-curated")
        val templatesRoot = File(rootfs, NucleiTemplateCatalog.ROOT_RELATIVE_DIR)

        // Create subset of curated directories out of order; leave http/cves empty.
        File(templatesRoot, "network").apply { mkdirs(); File(this, "banner.yaml").writeText("id: banner\n") }
        File(templatesRoot, "http/exposures").apply { mkdirs(); File(this, "env.yaml").writeText("id: env\n") }
        File(templatesRoot, "http/technologies").apply { mkdirs(); File(this, "tech.yaml").writeText("id: tech\n") }
        File(templatesRoot, "ssl").apply { mkdirs(); File(this, "tls.yaml").writeText("id: tls\n") }
        File(templatesRoot, "http/cves").mkdirs() // Empty dir must be skipped.

        val discovered = NucleiTemplateCatalog.discoverInstalledCategories(rootfs)
        assertEquals(
            listOf("technologies", "exposures", "ssl", "network"),
            discovered.map(NucleiTemplateCategory::id),
        )
        assertEquals(
            listOf(
                "/usr/share/nuclei-templates/http/technologies",
                "/usr/share/nuclei-templates/http/exposures",
                "/usr/share/nuclei-templates/ssl",
                "/usr/share/nuclei-templates/network",
            ),
            discovered.map(NucleiTemplateCategory::guestPath),
        )

        // Async wrapper on injected dispatcher must return identical categories.
        val dispatcher = StandardTestDispatcher(testScheduler)
        val discoveredAsync = NucleiTemplateCatalog.discoverInstalledCategoriesAsync(
            rootfsDir = rootfs,
            ioDispatcher = dispatcher,
        )
        assertEquals(discovered, discoveredAsync)
    }

    @Test
    fun templateCatalogReturnsEmptyWhenTemplatesDirMissing(): Unit {
        val rootfs = tempFolder.newFolder("rootfs-missing")
        assertTrue(NucleiTemplateCatalog.discoverInstalledCategories(rootfs).isEmpty())
    }

    @Test
    fun templateCatalogRejectsSymlinkEscapesOnRootAndChildSegments(): Unit {
        val outsideDir = tempFolder.newFolder("outside-templates").apply {
            File(this, "http/technologies").apply { mkdirs(); File(this, "t.yaml").writeText("id: t\n") }
            File(this, "leak.yaml").writeText("id: leak\n")
        }

        // Case 1: usr/share/nuclei-templates itself is a symlink escaping rootfs.
        val rootfsRootEscape = tempFolder.newFolder("rootfs-root-symlink")
        val shareDir = File(rootfsRootEscape, "usr/share").apply { mkdirs() }
        Files.createSymbolicLink(File(shareDir, "nuclei-templates").toPath(), outsideDir.toPath())
        assertTrue(NucleiTemplateCatalog.discoverInstalledCategories(rootfsRootEscape).isEmpty())

        // Case 2: Child directories (http/exposures and ssl) are symlinks escaping templates root.
        val rootfsChildEscape = tempFolder.newFolder("rootfs-child-symlink")
        val templatesRoot = File(rootfsChildEscape, NucleiTemplateCatalog.ROOT_RELATIVE_DIR).apply { mkdirs() }
        val httpDir = File(templatesRoot, "http").apply { mkdirs() }
        Files.createSymbolicLink(File(httpDir, "exposures").toPath(), outsideDir.toPath())
        Files.createSymbolicLink(File(templatesRoot, "ssl").toPath(), outsideDir.toPath())
        File(templatesRoot, "dns").apply { mkdirs(); File(this, "dns.yaml").writeText("id: dns\n") }

        val discovered = NucleiTemplateCatalog.discoverInstalledCategories(rootfsChildEscape)
        assertEquals(listOf("dns"), discovered.map(NucleiTemplateCategory::id))
    }

    @Test
    fun templateCatalogSafeFallbackCapsSkipsDisallowedAndHandlesRootFilesOnly(): Unit {
        val outsideDir = tempFolder.newFolder("outside-fallback").apply {
            File(this, "secret.yaml").writeText("id: secret\n")
        }

        // Fallback directory scan: no curated categories exist.
        val rootfsFallback = tempFolder.newFolder("rootfs-fallback")
        val templatesRoot = File(rootfsFallback, NucleiTemplateCatalog.ROOT_RELATIVE_DIR).apply { mkdirs() }

        // Disallowed, hidden, empty, and symlink directories must all be skipped.
        for (skipDir in listOf(".github", "code", "headless", "javascript", "file", "helpers", "profiles")) {
            File(templatesRoot, skipDir).apply { mkdirs(); File(this, "a.yaml").writeText("id: a\n") }
        }
        File(templatesRoot, "empty-cat").mkdirs()
        Files.createSymbolicLink(File(templatesRoot, "linked-cat").toPath(), outsideDir.toPath())

        // Create 15 valid non-empty directories to verify alphabetical sort + cap at 12.
        for (i in 1..15) {
            val name = "cat-${i.toString().padStart(2, '0')}"
            File(templatesRoot, name).apply { mkdirs(); File(this, "check.yaml").writeText("id: check\n") }
        }

        val fallbackCategories = NucleiTemplateCatalog.discoverInstalledCategories(rootfsFallback)
        assertEquals(NucleiTemplateCatalog.MAX_FALLBACK_CATEGORIES, fallbackCategories.size)
        assertEquals(
            (1..12).map { "cat-${it.toString().padStart(2, '0')}" },
            fallbackCategories.map(NucleiTemplateCategory::id),
        )
        assertEquals("Cat 01", fallbackCategories.first().label)
        assertEquals("/usr/share/nuclei-templates/cat-01", fallbackCategories.first().guestPath)

        // Root-file-only fallback: only regular template files directly under templates root.
        val rootfsRootOnly = tempFolder.newFolder("rootfs-root-only")
        val rootOnlyTemplates = File(rootfsRootOnly, NucleiTemplateCatalog.ROOT_RELATIVE_DIR).apply { mkdirs() }
        File(rootOnlyTemplates, "custom-root.yaml").writeText("id: custom-root\n")

        val rootOnlyCategories = NucleiTemplateCatalog.discoverInstalledCategories(rootfsRootOnly)
        assertEquals(
            listOf(
                NucleiTemplateCategory(
                    id = "all",
                    label = "All Templates",
                    relativePath = "",
                    guestPath = NucleiCommandPolicy.DEFAULT_TEMPLATES_DIR,
                ),
            ),
            rootOnlyCategories,
        )
    }

    @Test
    fun allSevenCuratedCategoryPathsAlignWithNucleiCommandPolicy(): Unit {
        assertEquals(7, NucleiTemplateCatalog.CURATED_CATEGORIES.size)
        for (category in NucleiTemplateCatalog.CURATED_CATEGORIES) {
            assertEquals(category.guestPath, NucleiCommandPolicy.validateTemplatePath(category.guestPath))

            val argv = NucleiCommandPolicy.buildArgv(
                manifest = nucleiManifest,
                values = mapOf(
                    "target_url" to "https://target.lab",
                    "template_path" to category.guestPath,
                ),
                executionMode = ExecutionMode.PROOT,
                templatesInstalled = true,
            )
            assertTrue("Expected '${category.guestPath}' in argv", category.guestPath in argv)

            assertThrows(
                "Expected rejection of '${category.guestPath}' when templates pack is uninstalled",
                CommandBuildException.InvalidInputException::class.java,
            ) {
                NucleiCommandPolicy.buildArgv(
                    manifest = nucleiManifest,
                    values = mapOf(
                        "target_url" to "https://target.lab",
                        "template_path" to category.guestPath,
                    ),
                    executionMode = ExecutionMode.PROOT,
                    templatesInstalled = false,
                )
            }
        }
    }

    @Test
    fun nucleiRuntimeConfigCreatesDefaultIgnoreFileIdempotentlyAndSupportsAsync(): Unit = runTest {
        val rootfs = tempFolder.newFolder("rootfs-nuclei-cfg")
        val ignoreFile = File(rootfs, "${NucleiRuntimeConfig.RELATIVE_CONFIG_DIR}/${NucleiRuntimeConfig.IGNORE_FILE_NAME}")
        assertFalse(ignoreFile.exists())

        assertTrue(NucleiRuntimeConfig.ensureNucleiIgnoreFile(rootfs))
        assertTrue(ignoreFile.isFile)
        assertFalse(ignoreFile.canExecute())
        assertEquals(NucleiRuntimeConfig.DEFAULT_IGNORE_YAML, ignoreFile.readText(Charsets.UTF_8))

        // Custom user content must be preserved untouched across sync and async calls (idempotent).
        val customYaml = "tags:\n  - custom-ignore\nfiles:\n  - custom.yaml\n"
        ignoreFile.writeText(customYaml, Charsets.UTF_8)

        assertTrue(NucleiRuntimeConfig.ensureNucleiIgnoreFile(rootfs))
        assertEquals(customYaml, ignoreFile.readText(Charsets.UTF_8))

        val dispatcher = StandardTestDispatcher(testScheduler)
        assertTrue(NucleiRuntimeConfig.ensureNucleiIgnoreFileAsync(rootfs, ioDispatcher = dispatcher))
        assertEquals(customYaml, ignoreFile.readText(Charsets.UTF_8))
    }

    @Test
    fun nucleiRuntimeConfigRejectsIntermediateAndLeafSymlinkEscapes(): Unit {
        val outsideDir = tempFolder.newFolder("outside-nuclei-cfg")

        // Case 1: root/.config is a symlink escaping rootfs.
        val rootfsConfigLink = tempFolder.newFolder("rootfs-config-symlink")
        val rootDir1 = File(rootfsConfigLink, "root").apply { mkdirs() }
        Files.createSymbolicLink(File(rootDir1, ".config").toPath(), outsideDir.toPath())
        assertFalse(NucleiRuntimeConfig.ensureNucleiIgnoreFile(rootfsConfigLink))
        assertFalse(File(outsideDir, "nuclei").exists())

        // Case 2: root/.config/nuclei is a symlink escaping rootfs.
        val rootfsNucleiLink = tempFolder.newFolder("rootfs-nuclei-symlink")
        val configDir2 = File(rootfsNucleiLink, "root/.config").apply { mkdirs() }
        Files.createSymbolicLink(File(configDir2, "nuclei").toPath(), outsideDir.toPath())
        assertFalse(NucleiRuntimeConfig.ensureNucleiIgnoreFile(rootfsNucleiLink))
        assertFalse(File(outsideDir, NucleiRuntimeConfig.IGNORE_FILE_NAME).exists())

        // Case 3: .nuclei-ignore is a symlink pointing to an existing outside file.
        val outsideExisting = File(outsideDir, "existing.txt").apply { writeText("DO_NOT_TOUCH", Charsets.UTF_8) }
        val rootfsExistingLeafLink = tempFolder.newFolder("rootfs-leaf-existing-symlink")
        val nucleiDir3 = File(rootfsExistingLeafLink, NucleiRuntimeConfig.RELATIVE_CONFIG_DIR).apply { mkdirs() }
        Files.createSymbolicLink(File(nucleiDir3, NucleiRuntimeConfig.IGNORE_FILE_NAME).toPath(), outsideExisting.toPath())
        assertFalse(NucleiRuntimeConfig.ensureNucleiIgnoreFile(rootfsExistingLeafLink))
        assertEquals("DO_NOT_TOUCH", outsideExisting.readText(Charsets.UTF_8))

        // Case 4: .nuclei-ignore is a dangling symlink pointing outside rootfs.
        val outsideDangling = File(outsideDir, "dangling-target.yaml")
        assertFalse(outsideDangling.exists())
        val rootfsDanglingLink = tempFolder.newFolder("rootfs-leaf-dangling-symlink")
        val nucleiDir4 = File(rootfsDanglingLink, NucleiRuntimeConfig.RELATIVE_CONFIG_DIR).apply { mkdirs() }
        Files.createSymbolicLink(File(nucleiDir4, NucleiRuntimeConfig.IGNORE_FILE_NAME).toPath(), outsideDangling.toPath())
        assertFalse(NucleiRuntimeConfig.ensureNucleiIgnoreFile(rootfsDanglingLink))
        assertFalse(outsideDangling.exists())
    }

    @Test
    fun nucleiRuntimeConfigCleanupRemovesIgnoreAndEmptyNucleiDirWhilePreservingConfigSiblings(): Unit {
        val rootfs = tempFolder.newFolder("rootfs-nuclei-cleanup")
        assertTrue(NucleiRuntimeConfig.ensureNucleiIgnoreFile(rootfs))

        val siblingFile = File(rootfs, "root/.config/other/settings.ini").apply {
            parentFile?.mkdirs()
            writeText("theme=dark\n", Charsets.UTF_8)
        }
        val nucleiDir = File(rootfs, NucleiRuntimeConfig.RELATIVE_CONFIG_DIR)
        val ignoreFile = File(nucleiDir, NucleiRuntimeConfig.IGNORE_FILE_NAME)
        assertTrue(ignoreFile.isFile)

        NucleiRuntimeConfig.cleanupNucleiIgnoreFile(rootfs)

        assertFalse(ignoreFile.exists())
        assertFalse(nucleiDir.exists())
        assertTrue(File(rootfs, "root/.config").isDirectory)
        assertTrue(siblingFile.isFile)
        assertEquals("theme=dark\n", siblingFile.readText(Charsets.UTF_8))

        // Non-empty nuclei dir (with another user file) keeps sibling intact while removing .nuclei-ignore.
        assertTrue(NucleiRuntimeConfig.ensureNucleiIgnoreFile(rootfs))
        val userConfig = File(nucleiDir, "config.yaml").apply { writeText("silent: true\n", Charsets.UTF_8) }
        NucleiRuntimeConfig.cleanupNucleiIgnoreFile(rootfs)

        assertFalse(ignoreFile.exists())
        assertTrue(nucleiDir.isDirectory)
        assertTrue(userConfig.isFile)
        assertEquals("silent: true\n", userConfig.readText(Charsets.UTF_8))
    }
}
