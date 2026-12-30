package com.aucorp.pocketsec.core.execution

import java.util.Locale

/**
 * Readiness lifecycle for safely enabling the full-screen `Open Terminal` button on a PTY session.
 */
enum class TerminalReadiness {
    NOT_APPLICABLE,
    CONNECTING,
    READY,
    ENDED,
}

/**
 * Immutable readiness tracking snapshot for a single running PTY session.
 */
data class ReadinessAssessment(
    val readiness: TerminalReadiness,
    val fatalErrorSeen: Boolean = false,
)

/**
 * Pure, deterministic state-machine evaluator governing [TerminalReadiness] transitions for
 * interactive and hybrid PTY sessions (`ssh`, `netcat`, `radare2`, and generic fallback tools).
 */
object TerminalReadinessEvaluator {

    private val RADARE2_PROMPT_REGEX = Regex("""\[0x[0-9a-fA-F]+\]>""")
    private val REDIS_PROMPT_REGEX = Regex("""[^:\s]+:\d+(?:\[\d+\])?>""")
    private val SOCAT_ERROR_REGEX = Regex("""socat\[\d+\]\s+[ef]\s+""", RegexOption.IGNORE_CASE)
    private val SOCAT_DIAGNOSTIC_REGEX = Regex("""socat\[\d+\]\s+[nidw]\s+""", RegexOption.IGNORE_CASE)

    private val FATAL_ERROR_SIGNATURES: List<String> = listOf(
        "connection refused",
        "could not resolve hostname",
        "name does not resolve",
        "no route to host",
        "connection timed out",
        "network is unreachable",
        "usage:",
        "cannot open",
        "no such file or directory",
        "permission denied",
        "failed to open",
        "invalid option",
        "unknown option",
        "address already in use",
        "bind failed",
        "cannot assign requested address",
        "temporary failure in name resolution",
        "proot error:",
        "chroot:",
        "can't execute",
        "host key verification failed",
        "remote host identification has changed",
        "connection closed by",
        "connection reset by peer",
        "unable to negotiate",
        "received disconnect",
        "too many authentication failures",
        "bad port",
        "bad configuration option",
        "cannot find file",
        "error 1045",
        "error 2002",
        "error 2003",
        "error 2005",
        "can't connect",
        "unknown server host",
        "access denied",
        "nt_status_logon_failure",
        "nt_status_access_denied",
        "nt_status_connection_refused",
        "nt_status_host_unreachable",
        "nt_status_bad_network_name",
        "do_connect:",
        "tree connect failed",
        "unable to open database",
        "file is not a database",
        "fatal:",
        "psql: error:",
        "could not connect to server",
        "connection to server at ",
        "password authentication failed",
        "could not translate host name",
        "could not connect to redis",
        "wrongpass",
        "err invalid password",
        "traceback (most recent call last)",
        "modulenotfounderror",
    )

    private val PENELOPE_READY_SIGNATURES: List<String> = listOf(
        "listening for reverse shells",
        "penelope>",
        "session ",
        "interface ",
    )

    private val QUIET_STABILITY_TOOL_IDS: Set<String> = setOf("netcat", "socat")

    private val SOCAT_READY_SIGNATURES: List<String> = listOf(
        "listening on",
        "starting data transfer loop",
        "successfully connected",
    )

    private val MARIADB_READY_SIGNATURES: List<String> = listOf(
        "enter password:",
        "welcome to the mariadb monitor",
        "welcome to the mysql monitor",
        "mariadb [",
        "mysql [",
    )

    private val SMBCLIENT_READY_SIGNATURES: List<String> = listOf(
        "password for",
        "smb: \\",
    )

    private val SSH_INTERACTIVE_PROMPT_SIGNATURES: List<String> = listOf(
        "continue connecting",
        "yes/no",
        "fingerprint",
        "password:",
        "passphrase",
        "verification code",
        "enter pin",
    )

    private val SSH_NON_READY_TRACE_PREFIXES: List<String> = listOf(
        "debug1:",
        "debug2:",
        "debug3:",
        "openssh_",
        "warning: permanently added",
        "authenticated to ",
        "pseudo-terminal will not be allocated",
        "kex_exchange_identification",
        "banner exchange",
        "ssh: ",
    )

    private val NETCAT_READY_SIGNATURES: List<String> = listOf(
        "listening on",
        "bound on",
        "open",
        "succeeded",
        "connection from",
        "received",
    )

    fun initialForStart(): ReadinessAssessment = ReadinessAssessment(
        readiness = TerminalReadiness.CONNECTING,
        fatalErrorSeen = false,
    )

    fun isFatalErrorLine(line: String): Boolean {
        val lower = line.trim().lowercase(Locale.ROOT)
        if (lower.isEmpty()) return false
        if (SOCAT_ERROR_REGEX.containsMatchIn(lower)) return true
        return FATAL_ERROR_SIGNATURES.any { it in lower }
    }

    fun onEchoStateChanged(
        toolId: String,
        current: ReadinessAssessment,
        isRunning: Boolean,
        isEchoDisabled: Boolean,
    ): ReadinessAssessment {
        if (!isRunning) {
            return current.copy(readiness = TerminalReadiness.ENDED)
        }
        if (current.readiness == TerminalReadiness.READY) {
            return current
        }
        if (current.fatalErrorSeen) {
            return current
        }
        if (isEchoDisabled && toolId !in QUIET_STABILITY_TOOL_IDS) {
            return current.copy(readiness = TerminalReadiness.READY)
        }
        return current
    }

    fun onOutputLine(
        toolId: String,
        current: ReadinessAssessment,
        line: String,
        isRunning: Boolean,
        isEchoDisabled: Boolean,
    ): ReadinessAssessment {
        if (!isRunning) {
            return current.copy(readiness = TerminalReadiness.ENDED)
        }
        if (current.readiness == TerminalReadiness.READY) {
            return current
        }

        val trimmed = line.trim()
        if (trimmed.isEmpty()) {
            return onEchoStateChanged(toolId, current, isRunning = true, isEchoDisabled = isEchoDisabled)
        }

        val lower = trimmed.lowercase(Locale.ROOT)
        if (lower.startsWith(POCKETSEC_SYNTHETIC_PREFIX) || lower.startsWith(PROOT_WARNING_PREFIX)) {
            return current
        }

        if (isFatalErrorLine(trimmed)) {
            return ReadinessAssessment(
                readiness = TerminalReadiness.CONNECTING,
                fatalErrorSeen = true,
            )
        }

        if (current.fatalErrorSeen) {
            return current
        }

        return when (toolId) {
            "ssh" -> evaluateSshLine(current, trimmed, lower, isEchoDisabled)
            "netcat" -> evaluateNetcatLine(current, lower)
            "radare2" -> evaluateRadare2Line(current, trimmed, lower)
            "mariadb" -> evaluateMariaDbLine(current, lower, isEchoDisabled)
            "smbclient" -> evaluateSmbClientLine(current, lower, isEchoDisabled)
            "sqlite3" -> evaluateSqliteLine(current, lower)
            "psql" -> evaluatePsqlLine(current, trimmed, lower, isEchoDisabled)
            "sftp" -> evaluateSftpLine(current, trimmed, lower, isEchoDisabled)
            "redis-cli" -> evaluateRedisLine(current, trimmed, lower, isEchoDisabled)
            "socat" -> evaluateSocatLine(current, lower)
            "penelope" -> evaluatePenelopeLine(current, lower, isEchoDisabled)
            else -> evaluateGenericLine(current, isEchoDisabled)
        }
    }

    fun onQuietStabilityElapsed(
        toolId: String,
        current: ReadinessAssessment,
        isRunning: Boolean,
    ): ReadinessAssessment {
        if (!isRunning) {
            return current.copy(readiness = TerminalReadiness.ENDED)
        }
        if (toolId !in QUIET_STABILITY_TOOL_IDS) {
            return current
        }
        if (current.readiness == TerminalReadiness.CONNECTING && !current.fatalErrorSeen) {
            return current.copy(readiness = TerminalReadiness.READY)
        }
        return current
    }

    fun onSessionEnded(current: ReadinessAssessment): ReadinessAssessment =
        current.copy(readiness = TerminalReadiness.ENDED)

    /**
     * Convenience pure snapshot evaluator for replaying an ordered sequence of output lines.
     */
    fun evaluateSnapshot(
        toolId: String,
        isRunning: Boolean,
        isEchoDisabled: Boolean,
        lines: List<String>,
        quietStabilityElapsed: Boolean = false,
    ): TerminalReadiness {
        if (!isRunning) return TerminalReadiness.ENDED
        var assessment = initialForStart()
        assessment = onEchoStateChanged(toolId, assessment, isRunning = true, isEchoDisabled = isEchoDisabled)
        for (line in lines) {
            assessment = onOutputLine(
                toolId = toolId,
                current = assessment,
                line = line,
                isRunning = true,
                isEchoDisabled = isEchoDisabled,
            )
        }
        if (quietStabilityElapsed) {
            assessment = onQuietStabilityElapsed(toolId, assessment, isRunning = true)
        }
        return assessment.readiness
    }

    private fun evaluateSshLine(
        current: ReadinessAssessment,
        trimmed: String,
        lower: String,
        isEchoDisabled: Boolean,
    ): ReadinessAssessment {
        if (isEchoDisabled) {
            return current.copy(readiness = TerminalReadiness.READY)
        }
        if (trimmed.length >= 3 && trimmed.all { it == '@' }) {
            return current
        }
        if (SSH_INTERACTIVE_PROMPT_SIGNATURES.any { it in lower }) {
            return current.copy(readiness = TerminalReadiness.READY)
        }
        if (SSH_NON_READY_TRACE_PREFIXES.any { lower.startsWith(it) }) {
            return current
        }
        return current.copy(readiness = TerminalReadiness.READY)
    }

    private fun evaluateNetcatLine(
        current: ReadinessAssessment,
        lower: String,
    ): ReadinessAssessment {
        if (lower.startsWith("nc:") || lower.startsWith("netcat:")) {
            return ReadinessAssessment(
                readiness = TerminalReadiness.CONNECTING,
                fatalErrorSeen = true,
            )
        }
        if (NETCAT_READY_SIGNATURES.any { it in lower }) {
            return current.copy(readiness = TerminalReadiness.READY)
        }
        return current.copy(readiness = TerminalReadiness.READY)
    }

    private fun evaluateRadare2Line(
        current: ReadinessAssessment,
        trimmed: String,
        lower: String,
    ): ReadinessAssessment {
        if (lower.startsWith("error:") || lower.startsWith("r_core_file_open")) {
            return ReadinessAssessment(
                readiness = TerminalReadiness.CONNECTING,
                fatalErrorSeen = true,
            )
        }
        if (RADARE2_PROMPT_REGEX.containsMatchIn(trimmed)) {
            return current.copy(readiness = TerminalReadiness.READY)
        }
        return current.copy(readiness = TerminalReadiness.READY)
    }

    private fun evaluateMariaDbLine(
        current: ReadinessAssessment,
        lower: String,
        isEchoDisabled: Boolean,
    ): ReadinessAssessment {
        if (isEchoDisabled || MARIADB_READY_SIGNATURES.any { it in lower }) {
            return current.copy(readiness = TerminalReadiness.READY)
        }
        return current
    }

    private fun evaluateSmbClientLine(
        current: ReadinessAssessment,
        lower: String,
        isEchoDisabled: Boolean,
    ): ReadinessAssessment {
        if (isEchoDisabled || SMBCLIENT_READY_SIGNATURES.any { it in lower }) {
            return current.copy(readiness = TerminalReadiness.READY)
        }
        return current
    }

    private fun evaluateSqliteLine(
        current: ReadinessAssessment,
        lower: String,
    ): ReadinessAssessment {
        if (lower.startsWith("error:") || lower.startsWith("parse error")) {
            return ReadinessAssessment(
                readiness = TerminalReadiness.CONNECTING,
                fatalErrorSeen = true,
            )
        }
        if ("sqlite>" in lower || "sqlite version" in lower) {
            return current.copy(readiness = TerminalReadiness.READY)
        }
        return current
    }

    private fun evaluatePsqlLine(
        current: ReadinessAssessment,
        trimmed: String,
        lower: String,
        isEchoDisabled: Boolean,
    ): ReadinessAssessment {
        if (isEchoDisabled ||
            "password for user" in lower ||
            "type \"help\" for help" in lower ||
            trimmed.endsWith("=#") ||
            trimmed.endsWith("=>")
        ) {
            return current.copy(readiness = TerminalReadiness.READY)
        }
        return current
    }

    private fun evaluateSftpLine(
        current: ReadinessAssessment,
        trimmed: String,
        lower: String,
        isEchoDisabled: Boolean,
    ): ReadinessAssessment {
        if (isEchoDisabled) {
            return current.copy(readiness = TerminalReadiness.READY)
        }
        if (trimmed.length >= 3 && trimmed.all { it == '@' }) {
            return current
        }
        if ("sftp>" in lower ||
            "connected to " in lower ||
            SSH_INTERACTIVE_PROMPT_SIGNATURES.any { it in lower }
        ) {
            return current.copy(readiness = TerminalReadiness.READY)
        }
        return current
    }

    private fun evaluateRedisLine(
        current: ReadinessAssessment,
        trimmed: String,
        lower: String,
        isEchoDisabled: Boolean,
    ): ReadinessAssessment {
        if ("not connected>" in lower) {
            return current
        }
        if (isEchoDisabled || REDIS_PROMPT_REGEX.containsMatchIn(trimmed)) {
            return current.copy(readiness = TerminalReadiness.READY)
        }
        return current
    }

    private fun evaluateSocatLine(
        current: ReadinessAssessment,
        lower: String,
    ): ReadinessAssessment {
        if (SOCAT_READY_SIGNATURES.any { it in lower }) {
            return current.copy(readiness = TerminalReadiness.READY)
        }
        if (SOCAT_DIAGNOSTIC_REGEX.containsMatchIn(lower)) {
            return current
        }
        return current.copy(readiness = TerminalReadiness.READY)
    }

    private fun evaluatePenelopeLine(
        current: ReadinessAssessment,
        lower: String,
        isEchoDisabled: Boolean,
    ): ReadinessAssessment {
        if (isEchoDisabled || PENELOPE_READY_SIGNATURES.any { it in lower }) {
            return current.copy(readiness = TerminalReadiness.READY)
        }
        return current
    }

    private fun evaluateGenericLine(
        current: ReadinessAssessment,
        isEchoDisabled: Boolean,
    ): ReadinessAssessment {
        if (isEchoDisabled) {
            return current.copy(readiness = TerminalReadiness.READY)
        }
        return current.copy(readiness = TerminalReadiness.READY)
    }

    private const val POCKETSEC_SYNTHETIC_PREFIX: String = "[pocketsec]"
    private const val PROOT_WARNING_PREFIX: String = "proot warning:"
}
