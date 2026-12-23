package com.aucorp.pocketsec.ui.screens.store

import com.aucorp.pocketsec.domain.ModuleCategory
import com.aucorp.pocketsec.domain.model.CatalogIndexEntry

/**
 * UI-ready catalog entry pairing manifest index metadata with local install state.
 */
data class StoreModuleItem(
    val entry: CatalogIndexEntry,
    val isInstalled: Boolean,
    val hasHighImpactFlag: Boolean = false,
)

/**
 * Pure JVM-testable filtering logic shared by the Store and My Tools tabs.
 */
object StoreFilter {

    fun filter(
        items: List<StoreModuleItem>,
        selectedCategory: ModuleCategory?,
        installedOnly: Boolean = false,
        query: String = "",
    ): List<StoreModuleItem> {
        val normalizedQuery = query.trim().lowercase()

        return items.filter { item ->
            if (installedOnly && !item.isInstalled) return@filter false
            if (selectedCategory != null && item.entry.category != selectedCategory) {
                return@filter false
            }
            if (normalizedQuery.isNotEmpty()) {
                val matchesName = item.entry.name.lowercase().contains(normalizedQuery)
                val matchesId = item.entry.id.lowercase().contains(normalizedQuery)
                val matchesDescription = item.entry.description
                    ?.lowercase()
                    ?.contains(normalizedQuery) == true
                if (!matchesName && !matchesId && !matchesDescription) {
                    return@filter false
                }
            }
            true
        }
    }
}
