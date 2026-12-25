package com.aucorp.pocketsec.security

import com.aucorp.pocketsec.core.ExecutionMode
import com.aucorp.pocketsec.data.AssetReader
import com.aucorp.pocketsec.data.CatalogRepository
import com.aucorp.pocketsec.domain.CommandBuildException
import com.aucorp.pocketsec.domain.SafeCommandBuilder
import com.aucorp.pocketsec.domain.model.InputFormat
import com.aucorp.pocketsec.domain.model.ModuleType
import com.aucorp.pocketsec.domain.model.ParameterType
import com.aucorp.pocketsec.domain.model.ToolManifest
import com.aucorp.pocketsec.domain.model.ToolParameter
import com.aucorp.pocketsec.domain.validator.InputValidator
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.File

class FullCatalogInjectionMatrixTest {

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
    fun rejectsInjectionPayloadsAcrossAllTextAndNumberParametersOfAll15MvpManifests() {
        val index = repository.loadIndex()
        assertEquals("Expected all 15 MVP manifests in catalog/index.json", 15, index.modules.size)

        var totalCasesTested = 0
        var toolCount = 0
        var resourceCount = 0

        for (entry in index.modules) {
            val manifest = repository.loadManifest(entry.id)
            if (manifest.moduleType == ModuleType.RESOURCE) {
                resourceCount += 1
                assertThrows(
                    "Resource manifest '${manifest.id}' must not be executable",
                    CommandBuildException.InvalidManifestException::class.java,
                ) {
                    SafeCommandBuilder.build(
                        manifest = manifest,
                        values = emptyMap(),
                        executionMode = ExecutionMode.PROOT,
                    )
                }
                continue
            }
            toolCount += 1
            val textOrNumberParams = manifest.parameters.filter {
                it.type == ParameterType.TEXT || it.type == ParameterType.NUMBER
            }

            for (param in textOrNumberParams) {
                val format = InputValidator.inferFormat(param)
                val baseline = buildValidBaseline(manifest)
                val executionMode = if (param.requiresRoot) ExecutionMode.ROOT else ExecutionMode.PROOT
                val payloads = payloadsForFormat(format)

                for (payload in payloads) {
                    val values = LinkedHashMap<String, Any?>(baseline)
                    values[param.id] = payload

                    assertThrows(
                        "Expected rejection for ${manifest.id}.${param.id} (format=$format) with payload='$payload'",
                        CommandBuildException.InvalidInputException::class.java,
                    ) {
                        SafeCommandBuilder.build(
                            manifest = manifest,
                            values = values,
                            executionMode = executionMode,
                        )
                    }
                    totalCasesTested += 1
                }
            }
        }

        assertEquals(14, toolCount)
        assertEquals(1, resourceCount)
        assertTrue(
            "Expected exhaustive injection matrix >= 400 cases across 14 tools, ran $totalCasesTested",
            totalCasesTested >= 400,
        )
    }

    @Test
    fun rejectsRootRequiredParametersInProotModeAcrossAll15MvpManifests() {
        val index = repository.loadIndex()
        assertEquals(15, index.modules.size)

        var rootParamsChecked = 0
        for (entry in index.modules) {
            val manifest = repository.loadManifest(entry.id)
            if (manifest.moduleType == ModuleType.RESOURCE) continue
            val rootParams = manifest.parameters.filter { it.requiresRoot }
            for (param in rootParams) {
                val values = buildValidBaseline(manifest).toMutableMap<String, Any?>()
                values[param.id] = validSampleValue(manifest, param)

                assertThrows(
                    "Expected RootRequiredException for ${manifest.id}.${param.id} in PROOT mode",
                    CommandBuildException.RootRequiredException::class.java,
                ) {
                    SafeCommandBuilder.build(
                        manifest = manifest,
                        values = values,
                        executionMode = ExecutionMode.PROOT,
                    )
                }
                rootParamsChecked += 1
            }
        }

        assertTrue("Expected >= 2 root-gated parameters verified across catalog", rootParamsChecked >= 2)
    }

    private fun payloadsForFormat(format: InputFormat): List<String> {
        val payloads = mutableListOf<String>()
        payloads.addAll(COMMON_INJECTION_PAYLOADS)

        if (format == InputFormat.URL) {
            payloads.addAll(URL_INJECTION_PAYLOADS)
        } else {
            payloads.addAll(NON_URL_AMPERSAND_PAYLOADS)
        }

        if (format == InputFormat.WORDLIST_PATH || format == InputFormat.FILE_PATH) {
            payloads.addAll(WORDLIST_TRAVERSAL_PAYLOADS)
        }

        if (format == InputFormat.FILE_PATH) {
            payloads.add("/usr/share/wordlists/common.txt")
        }

        if (format == InputFormat.NETWORK_INTERFACE) {
            payloads.addAll(NETWORK_INTERFACE_INJECTION_PAYLOADS)
        }

        if (format == InputFormat.HTTP_HEADER) {
            payloads.addAll(HTTP_HEADER_INJECTION_PAYLOADS)
        }

        return payloads
    }

    private fun buildValidBaseline(manifest: ToolManifest): Map<String, Any> {
        val baseline = LinkedHashMap<String, Any>()
        for (param in manifest.parameters) {
            if (!param.required && param.requiredUnless.isEmpty()) continue
            baseline[param.id] = validSampleValue(manifest, param)
        }
        return baseline
    }

    private fun validSampleValue(manifest: ToolManifest, param: ToolParameter): Any {
        return when (param.type) {
            ParameterType.TOGGLE -> true
            ParameterType.SELECT -> param.options.first()
            ParameterType.NUMBER -> 10
            ParameterType.TEXT -> when (param.id) {
                "target", "host", "list_host" -> "10.10.10.10"
                "url" -> if (manifest.id == "sqlmap") {
                    "http://10.10.10.10/item.php?id=1&cat=2"
                } else {
                    "http://10.10.10.10/FUZZ"
                }
                "wordlist" -> "/usr/share/wordlists/ctf-mini-wordlists/dirb-2.22/wordlists/common.txt"
                "file_path", "hash_file" -> "/work/sample.bin"
                "directory" -> "/usr/share/wordlists/ctf-mini-wordlists/dirb-2.22/wordlists"
                "user" -> "admin"
                else -> when (InputValidator.inferFormat(param)) {
                    InputFormat.IP_OR_HOST -> "10.10.10.10"
                    InputFormat.PORT_RANGE -> "80,443"
                    InputFormat.URL -> "https://target.lab/test?a=1&b=2"
                    InputFormat.FILE_PATH -> "/work/.ephemeral/test/sample.bin"
                    InputFormat.WORDLIST_PATH -> "/work/input.txt"
                    InputFormat.NETWORK_INTERFACE -> "wlan0"
                    InputFormat.HTTP_HEADER -> "Host: FUZZ.example.com"
                    InputFormat.INTEGER -> "10"
                    InputFormat.GENERIC -> "sample"
                }
            }
        }
    }

    private companion object {
        val COMMON_INJECTION_PAYLOADS: List<String> = listOf(
            "; id",
            "\$(whoami)",
            "`id`",
            "| cat /etc/passwd",
            "> /tmp/pwn",
            "< /etc/passwd",
            "10.0.0.1\nid",
            "10.0.0.1\rid",
            "10.0.0.1\u0000id",
            "--injected-flag",
            " -injected-flag",
        )

        val NON_URL_AMPERSAND_PAYLOADS: List<String> = listOf(
            "&& echo pwn",
            "a&b",
        )

        val URL_INJECTION_PAYLOADS: List<String> = listOf(
            "https://target.lab/?a=1;id",
            "https://target.lab/\$(whoami)",
            "https://target.lab/|id",
            "https://target.lab/\nid",
            "https://target.lab/path&evil",
            "file:///etc/passwd",
            "javascript:alert(1)",
        )

        val WORDLIST_TRAVERSAL_PAYLOADS: List<String> = listOf(
            "../../etc/passwd",
            "/etc/shadow",
            "/work/../../etc/passwd",
        )

        val NETWORK_INTERFACE_INJECTION_PAYLOADS: List<String> = listOf(
            "-oN",
            "wlan0;id",
            "../eth0",
            ".wlan0",
            "interface_longer_than_15_chars",
        )

        val HTTP_HEADER_INJECTION_PAYLOADS: List<String> = listOf(
            "Host: FUZZ.example.com\r\nX-Injected: true",
            "Host: FUZZ.example.com\nX-Injected: true",
            "Host: FUZZ.example.com\rX-Injected: true",
            "MissingColonHeader",
            "Host:   ",
            "Invalid Header: value",
            ": empty-name",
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
