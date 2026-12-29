package com.aucorp.pocketsec.ui.navigation

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class TabNavigationPolicyTest {

    @Test
    fun resolveTabReturnsMatchingTabOrFallsBackToMyTools(): Unit {
        for (tab in PocketSecTab.entries) {
            assertEquals(tab, TabNavigationPolicy.resolveTab(tab.name))
        }
        assertEquals(PocketSecTab.MY_TOOLS, TabNavigationPolicy.resolveTab(null))
        assertEquals(PocketSecTab.MY_TOOLS, TabNavigationPolicy.resolveTab(""))
        assertEquals(PocketSecTab.MY_TOOLS, TabNavigationPolicy.resolveTab("UNKNOWN_TAB"))
    }

    @Test
    fun shouldSwitchTabSkipsSameTabReselection(): Unit {
        for (tab in PocketSecTab.entries) {
            assertFalse(TabNavigationPolicy.shouldSwitchTab(tab, tab))
        }
        assertTrue(TabNavigationPolicy.shouldSwitchTab(PocketSecTab.MY_TOOLS, PocketSecTab.STORE))
        assertTrue(TabNavigationPolicy.shouldSwitchTab(PocketSecTab.STORE, PocketSecTab.TERMINAL))
        assertTrue(TabNavigationPolicy.shouldSwitchTab(PocketSecTab.TERMINAL, PocketSecTab.LOGS_AND_SYSTEM))
        assertTrue(TabNavigationPolicy.shouldSwitchTab(PocketSecTab.LOGS_AND_SYSTEM, PocketSecTab.MY_TOOLS))
    }

    @Test
    fun shouldCheckLogsAndStorageCacheMatchesOnlyLogsAndSystem(): Unit {
        assertTrue(TabNavigationPolicy.shouldCheckLogsAndStorageCache(PocketSecTab.LOGS_AND_SYSTEM))
        assertFalse(TabNavigationPolicy.shouldCheckLogsAndStorageCache(PocketSecTab.MY_TOOLS))
        assertFalse(TabNavigationPolicy.shouldCheckLogsAndStorageCache(PocketSecTab.STORE))
        assertFalse(TabNavigationPolicy.shouldCheckLogsAndStorageCache(PocketSecTab.TERMINAL))
    }
}
