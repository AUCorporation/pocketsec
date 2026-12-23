package com.aucorp.pocketsec.ui.navigation

import androidx.annotation.StringRes
import com.aucorp.pocketsec.R

/**
 * Top-level destinations rendered in the Material 3 bottom NavigationBar.
 */
enum class PocketSecTab(
    @StringRes val labelRes: Int,
) {
    MY_TOOLS(R.string.tab_my_tools),
    STORE(R.string.tab_store),
    TERMINAL(R.string.tab_terminal),
    LOGS_AND_SYSTEM(R.string.tab_logs_system),
}
