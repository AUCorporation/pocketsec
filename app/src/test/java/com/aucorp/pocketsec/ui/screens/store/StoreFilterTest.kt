package com.aucorp.pocketsec.ui.screens.store

import com.aucorp.pocketsec.data.files.ManagedWordlist
import com.aucorp.pocketsec.data.files.WorkspaceFileRepository
import com.aucorp.pocketsec.domain.ModuleCategory
import com.aucorp.pocketsec.domain.model.CatalogIndexEntry
import com.aucorp.pocketsec.domain.model.ModuleType
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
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

    @Test
    fun myToolsExcludesInstalledResourcePacksWhileKeepingInstalledTools() {
        val withResource = items + StoreModuleItem(
            entry = CatalogIndexEntry(
                id = "ctf-mini-wordlists",
                name = "CTF Mini Wordlists",
                category = ModuleCategory.WORDLIST,
                moduleType = ModuleType.RESOURCE,
                description = "Compact bundled wordlist pack",
                estimatedSizeMb = 2.0,
                requiresRootAny = false,
                manifestPath = "catalog/ctf-mini-wordlists.json",
            ),
            isInstalled = true,
        )

        val myTools = StoreFilter.filter(
            items = withResource,
            selectedCategory = null,
            installedOnly = true,
            excludeResources = true,
        )
        assertEquals(listOf("nmap", "sqlmap"), myTools.map { it.entry.id })
    }

    @Test
    fun storeFilterIncludesResourcePacksUnderAllAndWordlistCategory() {
        val withResource = items + StoreModuleItem(
            entry = CatalogIndexEntry(
                id = "ctf-mini-wordlists",
                name = "CTF Mini Wordlists",
                category = ModuleCategory.WORDLIST,
                moduleType = ModuleType.RESOURCE,
                description = "Compact bundled wordlist pack",
                estimatedSizeMb = 2.0,
                requiresRootAny = false,
                manifestPath = "catalog/ctf-mini-wordlists.json",
            ),
            isInstalled = false,
        )

        val allItems = StoreFilter.filter(withResource, selectedCategory = null)
        assertEquals(4, allItems.size)
        assertTrue(allItems.any { it.entry.id == "ctf-mini-wordlists" })

        val wordlistOnly = StoreFilter.filter(withResource, selectedCategory = ModuleCategory.WORDLIST)
        assertEquals(listOf("ctf-mini-wordlists"), wordlistOnly.map { it.entry.id })
    }

    @Test
    fun savedWordlistsGroupingSeparatesCustomAndGroupsBundledPacks() {
        val wordlists = listOf(
            ManagedWordlist(
                name = "my-custom.txt",
                guestPath = "/work/wordlists/user/my-custom.txt",
                sizeBytes = 1024L,
                isDeletable = true,
                isUserImported = true,
            ),
            ManagedWordlist(
                name = "common.txt",
                guestPath = "/usr/share/wordlists/ctf-mini-wordlists/common.txt",
                sizeBytes = 4096L,
                isDeletable = false,
                isUserImported = false,
                packId = "ctf-mini-wordlists",
                packName = "CTF Mini Wordlists",
            ),
            ManagedWordlist(
                name = "sub/extra.txt",
                guestPath = "/usr/share/wordlists/ctf-mini-wordlists/sub/extra.txt",
                sizeBytes = 2048L,
                isDeletable = false,
                isUserImported = false,
                packId = "ctf-mini-wordlists",
                packName = "CTF Mini Wordlists",
            ),
        )

        val custom = WorkspaceFileRepository.filterCustomWordlists(wordlists)
        assertEquals(listOf("my-custom.txt"), custom.map { it.displayName })

        val groups = WorkspaceFileRepository.groupBundledWordlists(wordlists)
        assertEquals(1, groups.size)
        assertEquals("ctf-mini-wordlists", groups[0].packId)
        assertEquals("CTF Mini Wordlists", groups[0].packName)
        assertEquals(listOf("common.txt", "sub/extra.txt"), groups[0].wordlists.map { it.displayName })

        val selectedPath = "/usr/share/wordlists/ctf-mini-wordlists/sub/extra.txt"
        assertTrue(groups[0].wordlists.any { it.containerPath == selectedPath })
    }

    @Test
    fun storeCardActionPolicyDisablesOpenForUninstalledAndPreventsBusyDoubleTap() {
        // Uninstalled tools & resource packs can never be opened (idle or busy).
        assertFalse(StoreCardActionPolicy.canOpen(isInstalled = false, isBusy = false))
        assertFalse(StoreCardActionPolicy.canOpen(isInstalled = false, isBusy = true))

        // Installed modules can be opened only when not busy.
        assertTrue(StoreCardActionPolicy.canOpen(isInstalled = true, isBusy = false))
        assertFalse(StoreCardActionPolicy.canOpen(isInstalled = true, isBusy = true))

        // Uninstall is disabled while busy or not installed.
        assertTrue(StoreCardActionPolicy.canUninstall(isInstalled = true, isBusy = false))
        assertFalse(StoreCardActionPolicy.canUninstall(isInstalled = true, isBusy = true))
        assertFalse(StoreCardActionPolicy.canUninstall(isInstalled = false, isBusy = false))

        // Install requires not installed, not busy, and rootfs ready.
        assertTrue(StoreCardActionPolicy.canInstall(isInstalled = false, isBusy = false, isRootfsReady = true))
        assertFalse(StoreCardActionPolicy.canInstall(isInstalled = false, isBusy = false, isRootfsReady = false))
        assertFalse(StoreCardActionPolicy.canInstall(isInstalled = false, isBusy = true, isRootfsReady = true))
        assertFalse(StoreCardActionPolicy.canInstall(isInstalled = true, isBusy = false, isRootfsReady = true))
    }
}
