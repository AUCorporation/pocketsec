package com.aucorp.pocketsec.data.settings

import android.content.Context
import android.content.SharedPreferences
import com.aucorp.pocketsec.core.ExecutionMode
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update

/**
 * User-selectable Material 3 theme preference.
 */
enum class ThemeMode {
    SYSTEM,
    LIGHT,
    DARK,
}

/**
 * Snapshot of persisted PocketSec application settings.
 */
data class AppSettings(
    val themeMode: ThemeMode = ThemeMode.SYSTEM,
    val amoledPureBlack: Boolean = false,
    val executionMode: ExecutionMode = ExecutionMode.PROOT,
)

/**
 * Reactive settings repository backed by app-private storage or in-memory state for tests.
 */
interface SettingsRepository {
    val settings: StateFlow<AppSettings>

    fun setThemeMode(mode: ThemeMode)

    fun setAmoledPureBlack(enabled: Boolean)

    fun setExecutionMode(mode: ExecutionMode)
}

/**
 * Lightweight [SharedPreferences]-backed [SettingsRepository] with defensive enum parsing.
 */
class SharedPreferencesSettingsRepository(
    context: Context,
) : SettingsRepository {

    private val prefs: SharedPreferences =
        context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    private val _settings = MutableStateFlow(loadInitialSettings())
    override val settings: StateFlow<AppSettings> = _settings.asStateFlow()

    override fun setThemeMode(mode: ThemeMode) {
        prefs.edit().putString(KEY_THEME_MODE, mode.name).apply()
        _settings.update { it.copy(themeMode = mode) }
    }

    override fun setAmoledPureBlack(enabled: Boolean) {
        prefs.edit().putBoolean(KEY_AMOLED_PURE_BLACK, enabled).apply()
        _settings.update { it.copy(amoledPureBlack = enabled) }
    }

    override fun setExecutionMode(mode: ExecutionMode) {
        prefs.edit().putString(KEY_EXECUTION_MODE, mode.name).apply()
        _settings.update { it.copy(executionMode = mode) }
    }

    private fun loadInitialSettings(): AppSettings {
        val themeMode = parseThemeMode(prefs.getString(KEY_THEME_MODE, null))
        val amoledPureBlack = prefs.getBoolean(KEY_AMOLED_PURE_BLACK, false)
        val executionMode = parseExecutionMode(prefs.getString(KEY_EXECUTION_MODE, null))
        return AppSettings(
            themeMode = themeMode,
            amoledPureBlack = amoledPureBlack,
            executionMode = executionMode,
        )
    }

    companion object {
        const val PREFS_NAME: String = "pocketsec_settings"
        private const val KEY_THEME_MODE: String = "theme_mode"
        private const val KEY_AMOLED_PURE_BLACK: String = "amoled_pure_black"
        private const val KEY_EXECUTION_MODE: String = "execution_mode"

        internal fun parseThemeMode(raw: String?): ThemeMode {
            if (raw.isNullOrBlank()) return ThemeMode.SYSTEM
            return runCatching { ThemeMode.valueOf(raw) }.getOrDefault(ThemeMode.SYSTEM)
        }

        internal fun parseExecutionMode(raw: String?): ExecutionMode {
            if (raw.isNullOrBlank()) return ExecutionMode.PROOT
            return runCatching { ExecutionMode.valueOf(raw) }.getOrDefault(ExecutionMode.PROOT)
        }
    }
}

/**
 * Pure in-memory [SettingsRepository] for JVM unit tests and Compose previews.
 */
class InMemorySettingsRepository(
    initial: AppSettings = AppSettings(),
) : SettingsRepository {

    private val _settings = MutableStateFlow(initial)
    override val settings: StateFlow<AppSettings> = _settings.asStateFlow()

    override fun setThemeMode(mode: ThemeMode) {
        _settings.update { it.copy(themeMode = mode) }
    }

    override fun setAmoledPureBlack(enabled: Boolean) {
        _settings.update { it.copy(amoledPureBlack = enabled) }
    }

    override fun setExecutionMode(mode: ExecutionMode) {
        _settings.update { it.copy(executionMode = mode) }
    }
}
