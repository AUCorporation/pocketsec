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
    fun rejectsInjectionPayloadsAcrossAllTextAndNumberParametersOfAll30Manifests(): Unit {
        val index = repository.loadIndex()
        assertEquals("Expected all 30 manifests in catalog/index.json", 30, index.modules.size)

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
                    for (conflictId in param.conflictsWith) {
                        values.remove(conflictId)
                    }
                    for (other in manifest.parameters) {
                        if (param.id in other.conflictsWith) {
                            values.remove(other.id)
                        }
                    }
                    values[param.id] = payload
                    for (candidate in manifest.parameters) {
                        if (candidate.id == param.id || candidate.id in values) continue
                        if (candidate.requiredUnless.isNotEmpty() &&
                            candidate.requiredUnless.none { it in values } &&
                            candidate.id !in param.conflictsWith &&
                            param.id !in candidate.conflictsWith &&
                            candidate.conflictsWith.none { it in values }
                        ) {
                            values[candidate.id] = validSampleValue(manifest, candidate)
                        }
                    }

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

        assertEquals(28, toolCount)
        assertEquals(2, resourceCount)
        assertTrue(
            "Expected exhaustive injection matrix >= 900 cases across 28 tools, ran $totalCasesTested",
            totalCasesTested >= 900,
        )
    }

    @Test
    fun rejectsRootRequiredParametersInProotModeAcrossAll30Manifests(): Unit {
        val index = repository.loadIndex()
        assertEquals(30, index.modules.size)

        var rootParamsChecked = 0
        val tcpdumpRootParamsChecked = mutableSetOf<String>()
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
                if (manifest.id == "tcpdump") {
                    tcpdumpRootParamsChecked.add(param.id)
                }
            }
        }

        assertTrue("Expected >= 5 root-gated parameters verified across catalog", rootParamsChecked >= 5)
        assertEquals(setOf("interface_name", "no_promiscuous", "snaplen"), tcpdumpRootParamsChecked)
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

        if (format == InputFormat.MAC_ADDRESS) {
            payloads.addAll(MAC_ADDRESS_INJECTION_PAYLOADS)
        }

        if (format == InputFormat.HOST_OR_HOST_PORT) {
            payloads.addAll(HOST_OR_HOST_PORT_INJECTION_PAYLOADS)
        }

        if (format == InputFormat.HYDRA_FORM) {
            payloads.addAll(HYDRA_FORM_INJECTION_PAYLOADS)
        }

        if (format == InputFormat.CVE_ID) {
            payloads.addAll(CVE_ID_INJECTION_PAYLOADS)
        }

        return payloads
    }

    private fun buildValidBaseline(manifest: ToolManifest): Map<String, Any> {
        val baseline = LinkedHashMap<String, Any>()
        for (param in manifest.parameters) {
            val isRequired = param.required ||
                (param.requiredUnless.isNotEmpty() && param.requiredUnless.none { it in baseline })
            if (!isRequired) continue
            if (param.conflictsWith.any { it in baseline }) continue
            baseline[param.id] = validSampleValue(manifest, param)
        }
        if (manifest.id == "socat" && "host" !in baseline) {
            baseline["host"] = "10.10.10.10"
        }
        return baseline
    }

    private fun validSampleValue(manifest: ToolManifest, param: ToolParameter): Any {
        return when (param.type) {
            ParameterType.TOGGLE -> true
            ParameterType.SELECT -> param.options.first()
            ParameterType.NUMBER -> if (param.id == "retries") 1 else 10
            ParameterType.TEXT -> when (param.id) {
                "target", "host", "list_host", "forward_host" -> "10.10.10.10"
                "target_url" -> "https://10.10.10.10"
                "template_path" -> "/work/custom.yaml"
                "severity" -> "high,critical"
                "tags" -> "cve"
                "url" -> if (manifest.id == "sqlmap") {
                    "http://10.10.10.10/item.php?id=1&cat=2"
                } else {
                    "http://10.10.10.10/FUZZ"
                }
                "wordlist" -> "/usr/share/wordlists/ctf-mini-wordlists/dirb-2.22/wordlists/common.txt"
                "file_path", "hash_file", "db_file", "identity_file" -> "/work/sample.bin"
                "directory" -> "/usr/share/wordlists/ctf-mini-wordlists/dirb-2.22/wordlists"
                "user" -> "admin"
                else -> when (InputValidator.inferFormat(param)) {
                    InputFormat.IP_OR_HOST -> "10.10.10.10"
                    InputFormat.HOST_OR_HOST_PORT -> "example.com:443"
                    InputFormat.PORT_RANGE -> "80,443"
                    InputFormat.URL -> "https://target.lab/test?a=1&b=2"
                    InputFormat.FILE_PATH -> "/work/.ephemeral/test/sample.bin"
                    InputFormat.WORDLIST_PATH -> "/work/input.txt"
                    InputFormat.NETWORK_INTERFACE -> "wlan0"
                    InputFormat.HTTP_HEADER -> "Host: FUZZ.example.com"
                    InputFormat.MAC_ADDRESS -> "AA:BB:CC:DD:EE:FF"
                    InputFormat.HYDRA_FORM -> "/login:user=^USER^&pass=^PASS^:F=Invalid"
                    InputFormat.CVE_ID -> "CVE-2021-44228"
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

        val MAC_ADDRESS_INJECTION_PAYLOADS: List<String> = listOf(
            "AA:BB:CC:DD:EE",
            "GG:HH:II:JJ:KK:LL",
            "AA-BB-CC-DD-EE-FF",
            "AA:BB:CC:DD:EE:FF;id",
            "-AA:BB:CC:DD:EE:FF",
        )

        val HOST_OR_HOST_PORT_INJECTION_PAYLOADS: List<String> = listOf(
            "example.com:0",
            "example.com:70000",
            "example.com:abc",
            "[::1]:99999",
            "example.com:443;id",
            "-example.com:443",
        )

        val HYDRA_FORM_INJECTION_PAYLOADS: List<String> = listOf(
            "/login:user=^USER^&&id",
            "/login:user=^USER^;id",
            "/login:user=^USER^|id",
            "/login:user=\$(whoami)",
            "/login:user=`id`",
            "/login:user=a\r\nb",
            "-l admin",
            "no_colon_or_slash",
        )

        val CVE_ID_INJECTION_PAYLOADS: List<String> = listOf(
            "CVE-2021",
            "2021-44228",
            "CVE-2021-44228;id",
            "CVE-2021-12345678",
            "-CVE-2021-44228",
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
