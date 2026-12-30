package com.aucorp.pocketsec.domain

import com.aucorp.pocketsec.domain.model.ModuleType
import com.aucorp.pocketsec.domain.model.ToolExecutionMode
import com.aucorp.pocketsec.domain.model.ToolManifest
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull

/**
 * Structured outcome describing whether a tool run should execute inside an interactive POSIX PTY
 * session, whether the user may toggle Interactive Terminal Mode, and which manifest parameter IDs
 * (if any) must be suppressed during interactive command construction.
 */
data class InteractiveModeDecision(
    val useInteractivePty: Boolean,
    val canEnableInteractiveMode: Boolean,
    val disabledReason: String? = null,
    val suppressedParameterIds: Set<String> = emptySet(),
    val suppressionNote: String? = null,
    val suppressedParameterNotes: Map<String, String> = emptyMap(),
)

/**
 * Pure domain policy governing Standard, Interactive, and Hybrid PTY execution behavior.
 */
object InteractiveExecutionPolicy {

    const val NETCAT_ZERO_IO_DISABLED_REASON: String =
        "Disabled while Zero-I/O scan (-z) is enabled"

    const val NETCAT_TIMEOUT_SUPPRESSION_NOTE: String =
        "Disabled in Interactive Terminal Mode so idle sessions stay open"

    const val NETCAT_TIMEOUT_CARD_SUPPRESSION_NOTE: String =
        "Timeout (-w) is bypassed in Interactive Terminal Mode so idle sessions stay open."

    const val RADARE2_QUIET_SUPPRESSION_NOTE: String =
        "Quiet mode (-q) is bypassed in Interactive Terminal Mode so radare2 stays open at its prompt."

    const val MARIADB_QUERY_CARD_SUPPRESSION_NOTE: String =
        "One-shot query (-e) is bypassed in Interactive Terminal Mode so MariaDB opens an interactive session."

    const val MARIADB_QUERY_SUPPRESSION_NOTE: String =
        "Disabled in Interactive Terminal Mode so MariaDB opens an interactive session"

    const val SMBCLIENT_INTERACTIVE_NOTE: String =
        "Share listing (-L) is replaced with an interactive share session (//host/share) when Interactive Terminal Mode is enabled."

    const val SQLITE_QUERY_CARD_SUPPRESSION_NOTE: String =
        "One-shot SQL query is bypassed in Interactive Terminal Mode so sqlite3 opens an interactive prompt."

    const val SQLITE_QUERY_SUPPRESSION_NOTE: String =
        "Disabled in Interactive Terminal Mode so sqlite3 opens an interactive prompt"

    const val PSQL_COMMAND_CARD_SUPPRESSION_NOTE: String =
        "One-shot command (-c) is bypassed in Interactive Terminal Mode so psql opens an interactive session."

    const val PSQL_COMMAND_SUPPRESSION_NOTE: String =
        "Disabled in Interactive Terminal Mode so psql opens an interactive session"

    const val REDIS_COMMAND_CARD_SUPPRESSION_NOTE: String =
        "One-shot Redis command is bypassed in Interactive Terminal Mode so redis-cli opens an interactive prompt."

    const val REDIS_COMMAND_SUPPRESSION_NOTE: String =
        "Disabled in Interactive Terminal Mode so redis-cli opens an interactive prompt"

    /**
     * Evaluates the effective PTY execution decision for [manifest] given [formValues] and the
     * user's [interactiveToggleEnabled] preference.
     */
    fun evaluate(
        manifest: ToolManifest,
        formValues: Map<String, Any?> = emptyMap(),
        interactiveToggleEnabled: Boolean = false,
    ): InteractiveModeDecision {
        if (manifest.moduleType == ModuleType.RESOURCE) {
            return InteractiveModeDecision(
                useInteractivePty = false,
                canEnableInteractiveMode = false,
            )
        }

        return when (manifest.executionMode) {
            ToolExecutionMode.STANDARD -> InteractiveModeDecision(
                useInteractivePty = false,
                canEnableInteractiveMode = false,
            )

            ToolExecutionMode.INTERACTIVE -> InteractiveModeDecision(
                useInteractivePty = true,
                canEnableInteractiveMode = true,
            )

            ToolExecutionMode.HYBRID -> evaluateHybrid(
                manifest = manifest,
                formValues = formValues,
                interactiveToggleEnabled = interactiveToggleEnabled,
            )
        }
    }

    private fun evaluateHybrid(
        manifest: ToolManifest,
        formValues: Map<String, Any?>,
        interactiveToggleEnabled: Boolean,
    ): InteractiveModeDecision {
        return when (manifest.id) {
            "netcat" -> {
                if (isToggleEnabled(formValues["zero_io"])) {
                    InteractiveModeDecision(
                        useInteractivePty = false,
                        canEnableInteractiveMode = false,
                        disabledReason = NETCAT_ZERO_IO_DISABLED_REASON,
                    )
                } else if (interactiveToggleEnabled) {
                    InteractiveModeDecision(
                        useInteractivePty = true,
                        canEnableInteractiveMode = true,
                        suppressedParameterIds = setOf("timeout"),
                        suppressionNote = NETCAT_TIMEOUT_CARD_SUPPRESSION_NOTE,
                        suppressedParameterNotes = mapOf("timeout" to NETCAT_TIMEOUT_SUPPRESSION_NOTE),
                    )
                } else {
                    InteractiveModeDecision(
                        useInteractivePty = false,
                        canEnableInteractiveMode = true,
                    )
                }
            }

            "radare2" -> {
                if (interactiveToggleEnabled) {
                    InteractiveModeDecision(
                        useInteractivePty = true,
                        canEnableInteractiveMode = true,
                        suppressedParameterIds = setOf("quiet"),
                        suppressionNote = RADARE2_QUIET_SUPPRESSION_NOTE,
                        suppressedParameterNotes = mapOf("quiet" to RADARE2_QUIET_SUPPRESSION_NOTE),
                    )
                } else {
                    InteractiveModeDecision(
                        useInteractivePty = false,
                        canEnableInteractiveMode = true,
                    )
                }
            }

            "mariadb" -> {
                if (interactiveToggleEnabled) {
                    InteractiveModeDecision(
                        useInteractivePty = true,
                        canEnableInteractiveMode = true,
                        suppressedParameterIds = setOf("query"),
                        suppressionNote = MARIADB_QUERY_CARD_SUPPRESSION_NOTE,
                        suppressedParameterNotes = mapOf("query" to MARIADB_QUERY_SUPPRESSION_NOTE),
                    )
                } else {
                    InteractiveModeDecision(
                        useInteractivePty = false,
                        canEnableInteractiveMode = true,
                    )
                }
            }

            "smbclient" -> {
                if (interactiveToggleEnabled) {
                    InteractiveModeDecision(
                        useInteractivePty = true,
                        canEnableInteractiveMode = true,
                        suppressionNote = SMBCLIENT_INTERACTIVE_NOTE,
                    )
                } else {
                    InteractiveModeDecision(
                        useInteractivePty = false,
                        canEnableInteractiveMode = true,
                    )
                }
            }

            "sqlite3" -> {
                if (interactiveToggleEnabled) {
                    InteractiveModeDecision(
                        useInteractivePty = true,
                        canEnableInteractiveMode = true,
                        suppressedParameterIds = setOf("sql_query"),
                        suppressionNote = SQLITE_QUERY_CARD_SUPPRESSION_NOTE,
                        suppressedParameterNotes = mapOf("sql_query" to SQLITE_QUERY_SUPPRESSION_NOTE),
                    )
                } else {
                    InteractiveModeDecision(
                        useInteractivePty = false,
                        canEnableInteractiveMode = true,
                    )
                }
            }

            "psql" -> {
                if (interactiveToggleEnabled) {
                    InteractiveModeDecision(
                        useInteractivePty = true,
                        canEnableInteractiveMode = true,
                        suppressedParameterIds = setOf("command"),
                        suppressionNote = PSQL_COMMAND_CARD_SUPPRESSION_NOTE,
                        suppressedParameterNotes = mapOf("command" to PSQL_COMMAND_SUPPRESSION_NOTE),
                    )
                } else {
                    InteractiveModeDecision(
                        useInteractivePty = false,
                        canEnableInteractiveMode = true,
                    )
                }
            }

            "redis-cli" -> {
                if (interactiveToggleEnabled) {
                    InteractiveModeDecision(
                        useInteractivePty = true,
                        canEnableInteractiveMode = true,
                        suppressedParameterIds = setOf("command"),
                        suppressionNote = REDIS_COMMAND_CARD_SUPPRESSION_NOTE,
                        suppressedParameterNotes = mapOf("command" to REDIS_COMMAND_SUPPRESSION_NOTE),
                    )
                } else {
                    InteractiveModeDecision(
                        useInteractivePty = false,
                        canEnableInteractiveMode = true,
                    )
                }
            }

            "sftp", "socat" -> InteractiveModeDecision(
                useInteractivePty = interactiveToggleEnabled,
                canEnableInteractiveMode = true,
            )

            else -> InteractiveModeDecision(
                useInteractivePty = interactiveToggleEnabled,
                canEnableInteractiveMode = true,
            )
        }
    }

    private fun isToggleEnabled(raw: Any?): Boolean = when (raw) {
        is Boolean -> raw
        is JsonPrimitive -> raw.booleanOrNull == true
        is String -> raw.equals("true", ignoreCase = true)
        else -> false
    }
}
