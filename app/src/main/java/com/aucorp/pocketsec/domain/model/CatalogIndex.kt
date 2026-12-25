package com.aucorp.pocketsec.domain.model

import com.aucorp.pocketsec.domain.ModuleCategory
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable

/**
 * Root catalog index deserialized from `assets/catalog/index.json`.
 */
@Serializable
data class CatalogIndex(
    @SerialName("schema_version")
    val schemaVersion: Int,
    val modules: List<CatalogIndexEntry>,
)

/**
 * Summary entry for a module listed in the PocketSec Store.
 */
@Serializable
data class CatalogIndexEntry(
    val id: String,
    val name: String,
    @SerialName("module_type")
    val moduleType: ModuleType = ModuleType.TOOL,
    val category: ModuleCategory,
    val description: String? = null,
    @SerialName("estimated_size_mb")
    val estimatedSizeMb: Double,
    @SerialName("requires_root_any")
    val requiresRootAny: Boolean = false,
    @SerialName("manifest_path")
    val manifestPath: String,
)
