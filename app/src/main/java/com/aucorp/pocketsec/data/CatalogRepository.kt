package com.aucorp.pocketsec.data

import android.content.Context
import com.aucorp.pocketsec.domain.model.CatalogIndex
import com.aucorp.pocketsec.domain.model.LegalDistribution
import com.aucorp.pocketsec.domain.model.ModuleLegal
import com.aucorp.pocketsec.domain.model.ModuleType
import com.aucorp.pocketsec.domain.model.ToolExecutionMode
import com.aucorp.pocketsec.domain.model.ToolManifest
import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.json.Json

/**
 * Abstraction over reading UTF-8 text assets so [CatalogRepository] can run in pure JVM tests.
 */
interface AssetReader {
    fun readText(assetPath: String): String
}

/**
 * Android [Context.getAssets]-backed implementation of [AssetReader].
 */
class AndroidAssetReader(
    private val context: Context,
) : AssetReader {
    override fun readText(assetPath: String): String {
        return context.assets.open(assetPath).bufferedReader(Charsets.UTF_8).use { it.readText() }
    }
}

/**
 * Loads and strictly validates offline catalog indexes, tool manifests, and Markdown guides.
 */
class CatalogRepository(
    private val assetReader: AssetReader,
    private val json: Json = DefaultJson,
) {
    fun loadIndex(): CatalogIndex {
        val raw = assetReader.readText(CatalogConstants.CATALOG_INDEX_PATH)
        val index = json.decodeFromString(CatalogIndex.serializer(), raw)
        require(index.schemaVersion >= 1) {
            "Catalog index schema_version must be >= 1."
        }
        for (entry in index.modules) {
            validateModuleId(entry.id)
            require(
                MANIFEST_PATH_REGEX.matches(entry.manifestPath) &&
                    !entry.manifestPath.contains("..") &&
                    !entry.manifestPath.contains('\u0000')
            ) {
                "Invalid manifest_path '${entry.manifestPath}' for module '${entry.id}'."
            }
        }
        return index
    }

    fun loadManifest(moduleId: String): ToolManifest {
        validateModuleId(moduleId)
        val assetPath = "${CatalogConstants.CATALOG_DIR}$moduleId.json"
        val raw = assetReader.readText(assetPath)
        val manifest = json.decodeFromString(ToolManifest.serializer(), raw)
        require(manifest.id == moduleId) {
            "Manifest id '${manifest.id}' does not match requested module '$moduleId'."
        }
        validateGuidePath(manifest.guidePath)
        validateLegal(manifest.id, manifest.legal)
        validateInteractiveQuickCommands(manifest)
        return manifest
    }

    fun loadAllManifests(): List<ToolManifest> {
        return loadIndex().modules.map { entry -> loadManifest(entry.id) }
    }

    fun loadGuide(guidePath: String): String {
        validateGuidePath(guidePath)
        return assetReader.readText(guidePath)
    }

    fun loadThirdPartyLicenses(): String {
        return assetReader.readText(CatalogConstants.THIRD_PARTY_LICENSES_PATH)
    }

    fun loadBundledLicenseText(fileName: String): String {
        require(fileName in CatalogConstants.BUNDLED_LICENSE_FILES) {
            "Unsupported or disallowed bundled license file '$fileName'."
        }
        return assetReader.readText("${CatalogConstants.LICENSES_DIR}$fileName")
    }

    companion object {
        private val MODULE_ID_REGEX = Regex("^[a-z0-9-]+$")
        private val MANIFEST_PATH_REGEX = Regex("^catalog/[a-z0-9-]+\\.json$")
        private val GUIDE_PATH_REGEX = Regex("^guides/[a-z0-9-]+\\.md$")

        @OptIn(ExperimentalSerializationApi::class)
        val DefaultJson: Json = Json {
            ignoreUnknownKeys = false
            explicitNulls = false
        }

        private fun validateModuleId(moduleId: String) {
            require(
                MODULE_ID_REGEX.matches(moduleId) &&
                    !moduleId.contains("..") &&
                    !moduleId.contains('\u0000')
            ) {
                "Invalid module id '$moduleId': must match ^[a-z0-9-]+$."
            }
        }

        private fun validateGuidePath(guidePath: String) {
            require(
                GUIDE_PATH_REGEX.matches(guidePath) &&
                    !guidePath.contains("..") &&
                    !guidePath.contains('\u0000') &&
                    !guidePath.contains('\\')
            ) {
                "Invalid guide path '$guidePath': must match ^guides/[a-z0-9-]+\\.md$."
            }
        }

        private fun validateLegal(moduleId: String, legal: ModuleLegal) {
            require(legal.licenseSpdx.isNotBlank()) {
                "Manifest '$moduleId' legal.license_spdx must not be blank."
            }
            require(isValidHttpsUrl(legal.upstreamUrl)) {
                "Manifest '$moduleId' legal.upstream_url must be a valid https:// URL."
            }
            require(isValidHttpsUrl(legal.licenseUrl)) {
                "Manifest '$moduleId' legal.license_url must be a valid https:// URL."
            }
            require(legal.distribution == LegalDistribution.RUNTIME_DOWNLOAD) {
                "Manifest '$moduleId' legal.distribution must be runtime_download."
            }
        }

        private fun isValidHttpsUrl(url: String): Boolean {
            return url.startsWith(HTTPS_PREFIX) &&
                !url.any(Char::isWhitespace) &&
                url.removePrefix(HTTPS_PREFIX).isNotBlank()
        }

        private const val HTTPS_PREFIX: String = "https://"
        const val MAX_INTERACTIVE_QUICK_COMMANDS: Int = 10
        const val MAX_QUICK_COMMAND_LABEL_LENGTH: Int = 24
        const val MAX_QUICK_COMMAND_LENGTH: Int = 80

        /**
         * Enforces schema-equivalent safety rules on [ToolManifest.interactiveQuickCommands]:
         * permitted strictly on `tool` modules with `interactive` or `hybrid` execution mode,
         * max 10 items, unique non-blank labels (1..24 chars), non-blank commands (1..80 chars,
         * preserving trailing space on templates), and zero ASCII control characters (`<= 0x1F` or `0x7F`).
         */
        fun validateInteractiveQuickCommands(manifest: ToolManifest) {
            val commands = manifest.interactiveQuickCommands
            if (commands.isEmpty()) return

            require(manifest.moduleType == ModuleType.TOOL) {
                "Manifest '${manifest.id}' interactive_quick_commands is only permitted on tool modules."
            }
            require(
                manifest.executionMode == ToolExecutionMode.INTERACTIVE ||
                    manifest.executionMode == ToolExecutionMode.HYBRID
            ) {
                "Manifest '${manifest.id}' interactive_quick_commands is only permitted on interactive or hybrid tools."
            }
            require(commands.size <= MAX_INTERACTIVE_QUICK_COMMANDS) {
                "Manifest '${manifest.id}' declares ${commands.size} interactive_quick_commands (max $MAX_INTERACTIVE_QUICK_COMMANDS)."
            }

            val seenLabels = HashSet<String>(commands.size)
            for ((index, entry) in commands.withIndex()) {
                val label = entry.label
                require(label.isNotBlank() && label.length in 1..MAX_QUICK_COMMAND_LABEL_LENGTH) {
                    "Manifest '${manifest.id}' interactive_quick_commands[$index].label must be 1..$MAX_QUICK_COMMAND_LABEL_LENGTH non-blank chars."
                }
                require(!containsAsciiControlChar(label)) {
                    "Manifest '${manifest.id}' interactive_quick_commands[$index].label must not contain ASCII control characters."
                }
                require(seenLabels.add(label)) {
                    "Manifest '${manifest.id}' has duplicate interactive_quick_commands label '$label'."
                }

                val command = entry.command
                require(command.isNotBlank() && command.length in 1..MAX_QUICK_COMMAND_LENGTH) {
                    "Manifest '${manifest.id}' interactive_quick_commands[$index].command must be 1..$MAX_QUICK_COMMAND_LENGTH non-blank chars."
                }
                require(!containsAsciiControlChar(command)) {
                    "Manifest '${manifest.id}' interactive_quick_commands[$index].command must not contain ASCII control characters."
                }
            }
        }

        private fun containsAsciiControlChar(text: String): Boolean {
            return text.any { ch -> ch.code <= 0x1F || ch.code == 0x7F }
        }
    }
}
