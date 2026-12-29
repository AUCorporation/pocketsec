package com.aucorp.pocketsec.ui.navigation

/**
 * Pure JVM-testable policy governing bottom-navigation tab resolution, no-op reselection guards,
 * and lazy cache checks on tab entry.
 */
object TabNavigationPolicy {

    fun resolveTab(savedTabName: String?): PocketSecTab {
        if (savedTabName.isNullOrBlank()) return PocketSecTab.MY_TOOLS
        return PocketSecTab.entries.firstOrNull { it.name == savedTabName } ?: PocketSecTab.MY_TOOLS
    }

    fun shouldSwitchTab(current: PocketSecTab, target: PocketSecTab): Boolean {
        return current != target
    }

    fun shouldCheckLogsAndStorageCache(tab: PocketSecTab): Boolean {
        return tab == PocketSecTab.LOGS_AND_SYSTEM
    }
}
