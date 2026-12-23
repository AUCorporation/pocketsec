package com.aucorp.pocketsec.data

import android.content.Context
import com.aucorp.pocketsec.domain.model.CatalogIndex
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
        return manifest
    }

    fun loadGuide(guidePath: String): String {
        validateGuidePath(guidePath)
        return assetReader.readText(guidePath)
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
    }
}
