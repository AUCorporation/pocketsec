package com.aucorp.pocketsec.core.explorer

import com.aucorp.pocketsec.core.ExecutionMode
import com.aucorp.pocketsec.core.execution.LogLine
import com.aucorp.pocketsec.core.execution.StreamType
import com.aucorp.pocketsec.domain.CommandBuildException
import com.aucorp.pocketsec.domain.ModuleCategory
import com.aucorp.pocketsec.domain.NucleiCommandPolicy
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
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class NucleiExplorerAndPolicyTest {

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
}
