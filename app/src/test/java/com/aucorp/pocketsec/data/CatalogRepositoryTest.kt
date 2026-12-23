package com.aucorp.pocketsec.data

import com.aucorp.pocketsec.core.ExecutionMode
import com.aucorp.pocketsec.domain.SafeCommandBuilder
import com.aucorp.pocketsec.domain.model.InputFormat
import com.aucorp.pocketsec.domain.model.ToolManifest
import com.aucorp.pocketsec.domain.validator.InputValidator
import org.junit.Assert.assertEquals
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
    fun loadsAll15MvpManifestsGuidesAndBuildsEveryPresetSafely() {
        val index = repository.loadIndex()
        assertEquals(1, index.schemaVersion)
        assertEquals("Expected all 15 MVP modules in index.json", 15, index.modules.size)

        var totalPresetsValidated = 0
        for (entry in index.modules) {
            val manifest = repository.loadManifest(entry.id)
            assertEquals(entry.id, manifest.id)
            assertEquals(entry.name, manifest.name)
            assertEquals(entry.category, manifest.category)

            val guide = repository.loadGuide(manifest.guidePath)
            assertTrue("Guide for '${manifest.id}' must not be blank", guide.isNotBlank())
            assertTrue(
                "Manifest '${manifest.id}' must define at least one preset",
                manifest.presets.isNotEmpty(),
            )
            assertTrue(
                "Manifest '${manifest.id}' must define at least one output_tip",
                manifest.outputTips.isNotEmpty(),
            )

            for (preset in manifest.presets) {
                val presetRequiresRoot = preset.values.keys.any { paramId ->
                    manifest.parameters.firstOrNull { it.id == paramId }?.requiresRoot == true
                }
                val mode = if (presetRequiresRoot) ExecutionMode.ROOT else ExecutionMode.PROOT
                val overrides = buildRequiredOverrides(manifest, preset.values.keys)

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

        assertTrue("Expected >= 30 total presets validated across 15 tools", totalPresetsValidated >= 30)
    }

    private fun buildRequiredOverrides(
        manifest: ToolManifest,
        presetKeys: Set<String>,
    ): Map<String, Any> {
        val overrides = LinkedHashMap<String, Any>()
        for (param in manifest.parameters) {
            if (!param.required || param.id in presetKeys) continue
            val sampleValue: Any = when (param.id) {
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
                    InputFormat.URL -> "https://example.com/test?a=1&b=2"
                    InputFormat.FILE_PATH -> "/work/.ephemeral/test/sample.bin"
                    InputFormat.WORDLIST_PATH -> "/work/input.txt"
                    InputFormat.NETWORK_INTERFACE -> "wlan0"
                    InputFormat.INTEGER -> 10
                    InputFormat.GENERIC -> "sample"
                }
            }
            overrides[param.id] = sampleValue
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
