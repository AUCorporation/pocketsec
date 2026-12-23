package com.aucorp.pocketsec.ui.screens.store

import com.aucorp.pocketsec.domain.ModuleCategory
import com.aucorp.pocketsec.domain.model.CatalogIndexEntry
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class StoreFilterTest {

    private val items = listOf(
        StoreModuleItem(
            entry = CatalogIndexEntry(
                id = "nmap",
                name = "Nmap",
                category = ModuleCategory.NETWORK,
                description = "Network discovery and port scanner",
                estimatedSizeMb = 6.5,
                requiresRootAny = true,
                manifestPath = "catalog/nmap.json",
            ),
            isInstalled = true,
            hasHighImpactFlag = true,
        ),
        StoreModuleItem(
            entry = CatalogIndexEntry(
                id = "nikto",
                name = "Nikto",
                category = ModuleCategory.WEB,
                description = "Web server vulnerability scanner",
                estimatedSizeMb = 4.2,
                requiresRootAny = false,
                manifestPath = "catalog/nikto.json",
            ),
            isInstalled = false,
        ),
        StoreModuleItem(
            entry = CatalogIndexEntry(
                id = "sqlmap",
                name = "SQLMap",
                category = ModuleCategory.DATABASE,
                description = "Automated SQL injection tool",
                estimatedSizeMb = 8.0,
                requiresRootAny = false,
                manifestPath = "catalog/sqlmap.json",
            ),
            isInstalled = true,
        ),
    )

    @Test
    fun allCategoryReturnsEveryItem() {
        val result = StoreFilter.filter(items, selectedCategory = null)
        assertEquals(3, result.size)
    }

    @Test
    fun categoryFilterMatchesExactCategory() {
        val networkOnly = StoreFilter.filter(items, selectedCategory = ModuleCategory.NETWORK)
        assertEquals(listOf("nmap"), networkOnly.map { it.entry.id })

        val webOnly = StoreFilter.filter(items, selectedCategory = ModuleCategory.WEB)
        assertEquals(listOf("nikto"), webOnly.map { it.entry.id })

        val forensicsOnly = StoreFilter.filter(items, selectedCategory = ModuleCategory.FORENSICS)
        assertTrue(forensicsOnly.isEmpty())
    }

    @Test
    fun installedOnlyTracksInstallAndUninstallTransitions() {
        val installed = StoreFilter.filter(items, selectedCategory = null, installedOnly = true)
        assertEquals(listOf("nmap", "sqlmap"), installed.map { it.entry.id })

        val afterUninstall = items.map { item ->
            if (item.entry.id == "nmap") item.copy(isInstalled = false) else item
        }
        val remainingInstalled = StoreFilter.filter(
            afterUninstall,
            selectedCategory = null,
            installedOnly = true,
        )
        assertEquals(listOf("sqlmap"), remainingInstalled.map { it.entry.id })
    }

    @Test
    fun queryMatchesNameIdAndDescriptionCaseInsensitively() {
        assertEquals(
            listOf("nikto"),
            StoreFilter.filter(items, selectedCategory = null, query = "  VULNERABILITY ").map { it.entry.id },
        )
        assertEquals(
            listOf("sqlmap"),
            StoreFilter.filter(items, selectedCategory = null, query = "SQL").map { it.entry.id },
        )
        assertEquals(
            listOf("nmap"),
            StoreFilter.filter(items, selectedCategory = null, query = "nMaP").map { it.entry.id },
        )
    }
}
