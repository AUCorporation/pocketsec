package com.aucorp.pocketsec.domain

import com.aucorp.pocketsec.domain.model.InputFormat
import com.aucorp.pocketsec.domain.validator.InputValidator
import com.aucorp.pocketsec.domain.validator.ValidationResult

/**
 * Structured safe modes supported by [SocatCommandPolicy].
 * Arbitrary `EXEC:`, `SYSTEM:`, and `SHELL:` socat address specs are unconditionally forbidden.
 */
enum class SocatMode(val wireValue: String) {
    TCP_CONNECT("tcp_connect"),
    TCP_LISTEN("tcp_listen"),
    TLS_CONNECT("tls_connect"),
    UDP_CONNECT("udp_connect"),
    TCP_FORWARD("tcp_forward"),
    ;

    companion object {
        fun fromWireValue(raw: String?): SocatMode {
            val normalized = raw?.trim().orEmpty()
            return entries.firstOrNull { it.wireValue == normalized }
                ?: throw CommandBuildException.InvalidInputException(
                    parameterId = "mode",
                    reason = "Unsupported socat mode '$normalized'.",
                )
        }
    }
}

/**
 * Pure domain command builder for `socat` enforcing structured network-only address specs
 * and blocking `EXEC:`, `SYSTEM:`, `SHELL:`, `exec=`, `system=`, `shell=` command execution.
 */
object SocatCommandPolicy {

    private val FORBIDDEN_EXEC_TOKEN_REGEX = Regex(
        """(?:^|[^a-z0-9_])(?:exec|system|shell)\s*[:=]""",
        RegexOption.IGNORE_CASE,
    )

    val POLICY_MANAGED_TOGGLE_IDS: Set<String> = setOf(
        "reuseaddr",
        "tls_no_verify",
    )

    /**
     * Rejects any raw string containing `EXEC:`, `SYSTEM:`, `SHELL:`, `exec=`, `system=`, `shell=`,
     * or shell/control metacharacters.
     */
    fun rejectForbiddenAddressTokens(raw: String, parameterId: String = "socat") {
        if (InputValidator.containsForbiddenCharacters(raw) || FORBIDDEN_EXEC_TOKEN_REGEX.containsMatchIn(raw)) {
            throw CommandBuildException.InvalidInputException(
                parameterId = parameterId,
                reason = "Forbidden socat EXEC/SYSTEM/SHELL address directive or metacharacter detected.",
            )
        }
    }

    /**
     * Assembles a validated `socat` argv list from already-validated form values and active toggle IDs.
     */
    fun buildArgv(
        validatedValues: Map<String, String>,
        activeToggles: Set<String>,
    ): List<String> {
        for ((paramId, value) in validatedValues) {
            rejectForbiddenAddressTokens(value, parameterId = paramId)
        }

        val mode = SocatMode.fromWireValue(validatedValues["mode"])
        val port = parseValidatedPort(validatedValues["port"], parameterId = "port")
        val verbose = "verbose" in activeToggles
        val reuseAddr = "reuseaddr" in activeToggles
        val tlsNoVerify = "tls_no_verify" in activeToggles

        val args = ArrayList<String>(5)
        args.add("socat")
        if (verbose) {
            args.add("-d")
        }

        when (mode) {
            SocatMode.TCP_CONNECT -> {
                val host = requireValidatedHost(validatedValues["host"], parameterId = "host")
                args.add("-")
                args.add("TCP:$host:$port")
            }

            SocatMode.TCP_LISTEN -> {
                val opts = if (reuseAddr) ",reuseaddr" else ""
                args.add("-")
                args.add("TCP-LISTEN:$port$opts")
            }

            SocatMode.TLS_CONNECT -> {
                val host = requireValidatedHost(validatedValues["host"], parameterId = "host")
                val verifyFlag = if (tlsNoVerify) "0" else "1"
                args.add("-")
                args.add("OPENSSL:$host:$port,verify=$verifyFlag")
            }

            SocatMode.UDP_CONNECT -> {
                val host = requireValidatedHost(validatedValues["host"], parameterId = "host")
                args.add("-")
                args.add("UDP:$host:$port")
            }

            SocatMode.TCP_FORWARD -> {
                val fwdHost = requireValidatedHost(validatedValues["forward_host"], parameterId = "forward_host")
                val fwdPort = parseValidatedPort(validatedValues["forward_port"], parameterId = "forward_port")
                val reuseOpt = if (reuseAddr) ",reuseaddr" else ""
                args.add("TCP-LISTEN:$port$reuseOpt,fork")
                args.add("TCP:$fwdHost:$fwdPort")
            }
        }

        return args.toList()
    }

    private fun requireValidatedHost(raw: String?, parameterId: String): String {
        val trimmed = raw?.trim().orEmpty()
        if (trimmed.isEmpty()) {
            throw CommandBuildException.MissingRequiredParameterException(
                parameterId = parameterId,
                customMessage = "Parameter '$parameterId' is required for the selected socat mode.",
            )
        }
        rejectForbiddenAddressTokens(trimmed, parameterId = parameterId)
        if (trimmed.contains('/')) {
            throw CommandBuildException.InvalidInputException(
                parameterId = parameterId,
                reason = "Host must not contain CIDR or path slashes.",
            )
        }
        val valid = when (val res = InputValidator.validate(trimmed, InputFormat.IP_OR_HOST, allowLeadingDash = false)) {
            is ValidationResult.Valid -> res.value
            is ValidationResult.Invalid -> throw CommandBuildException.InvalidInputException(
                parameterId = parameterId,
                reason = res.reason,
            )
        }
        return if (valid.contains(':')) "[$valid]" else valid
    }

    private fun parseValidatedPort(raw: String?, parameterId: String): Int {
        val trimmed = raw?.trim().orEmpty()
        if (trimmed.isEmpty()) {
            throw CommandBuildException.MissingRequiredParameterException(
                parameterId = parameterId,
                customMessage = "Parameter '$parameterId' is required for the selected socat mode.",
            )
        }
        val parsed = trimmed.toIntOrNull()
        if (parsed == null || parsed !in 1..65535) {
            throw CommandBuildException.InvalidInputException(
                parameterId = parameterId,
                reason = "Port must be an integer between 1 and 65535 (got '$trimmed').",
            )
        }
        return parsed
    }
}
