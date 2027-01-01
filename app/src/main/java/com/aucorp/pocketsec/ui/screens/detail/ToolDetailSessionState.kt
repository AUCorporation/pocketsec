package com.aucorp.pocketsec.ui.screens.detail

import androidx.compose.runtime.saveable.Saver
import com.aucorp.pocketsec.core.execution.LogLine
import com.aucorp.pocketsec.core.explorer.DbExplorerState
import com.aucorp.pocketsec.core.explorer.NmapScanSummary
import com.aucorp.pocketsec.core.explorer.Radare2ExplorerState
import com.aucorp.pocketsec.core.explorer.RemoteFileExplorerState
import com.aucorp.pocketsec.ui.form.ToolFormState

/**
 * Strictly in-memory holder scoped to the currently opened `toolId` in `PocketSecAppRoot`.
 *
 * Keeps ToolDetailScreen state intact when switching to `InteractiveToolSessionScreen` and back,
 * and MUST NEVER be Parcelable or serialized into Android `Bundle` / `rememberSaveable` because it
 * holds transient memory-only credential fields (`credentialPassword`, `smbDomain`, `smbShareName`).
 */
class ToolDetailRetainedState(val toolId: String) {
    var formState: ToolFormState? = null
    var selectedTabIndex: Int = 0
    var interactiveToggleEnabled: Boolean? = null
    var lastRunWasInteractive: Boolean? = null
    var outputViewMode: OutputViewMode? = null
    var outputLines: List<LogLine> = emptyList()
    var nmapSummary: NmapScanSummary? = null
    var sqlmapGuidedState: SqlmapGuidedUiState = SqlmapGuidedUiState()
    var sqlmapTrackedUrl: String? = null
    var dbExplorerState: DbExplorerState = DbExplorerState()
    var dbTrackedConnectionKey: String? = null
    var fileExplorerState: RemoteFileExplorerState = RemoteFileExplorerState()
    var fileTrackedConnectionKey: String? = null
    var radare2ExplorerState: Radare2ExplorerState = Radare2ExplorerState()
    var searchSploitFilterState: SearchSploitFilterState = SearchSploitFilterState()
    var nucleiFilterState: NucleiExplorerFilterState = NucleiExplorerFilterState()
    var sftpAuthInteractiveHint: String? = null

    // Strictly memory-only transient credentials; discarded when toolId changes or closes.
    var credentialPassword: String = ""
    var smbDomain: String = ""
    var smbShareName: String = ""
}

/**
 * Pure JVM-testable codec for saving ONLY non-secret `String` and `Boolean` entries from
 * `ToolFormState.values` across configuration changes (e.g. screen rotation while in the
 * interactive terminal).
 */
object ToolFormValuesCodec {

    private const val TYPE_STRING = "S"
    private const val TYPE_BOOLEAN = "B"

    private val SECRET_KEY_TOKENS = listOf(
        "password",
        "passwd",
        "secret",
        "token",
        "credential",
        "api_key",
        "apikey",
        "passphrase",
    )

    fun isSecretKey(key: String): Boolean {
        val normalized = key.lowercase()
        return SECRET_KEY_TOKENS.any { token -> token in normalized }
    }

    fun encode(values: Map<String, Any>): ArrayList<String> {
        val encoded = ArrayList<String>()
        for ((key, value) in values) {
            if (isSecretKey(key)) continue
            when (value) {
                is String -> {
                    encoded.add(key)
                    encoded.add(TYPE_STRING)
                    encoded.add(value)
                }
                is Boolean -> {
                    encoded.add(key)
                    encoded.add(TYPE_BOOLEAN)
                    encoded.add(value.toString())
                }
            }
        }
        return encoded
    }

    fun decode(encoded: List<String>): Map<String, Any> {
        if (encoded.size < 3 || encoded.size % 3 != 0) return emptyMap()
        val decoded = LinkedHashMap<String, Any>()
        var index = 0
        while (index + 2 < encoded.size) {
            val key = encoded[index]
            val typeTag = encoded[index + 1]
            val rawValue = encoded[index + 2]
            index += 3
            if (isSecretKey(key)) continue
            when (typeTag) {
                TYPE_STRING -> decoded[key] = rawValue
                TYPE_BOOLEAN -> {
                    when (rawValue) {
                        "true" -> decoded[key] = true
                        "false" -> decoded[key] = false
                    }
                }
            }
        }
        return decoded
    }
}

val ToolFormValuesSaver: Saver<Map<String, Any>, ArrayList<String>> = Saver(
    save = { values -> ToolFormValuesCodec.encode(values) },
    restore = { encoded -> ToolFormValuesCodec.decode(encoded) },
)
