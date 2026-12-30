package com.aucorp.pocketsec.domain

import com.aucorp.pocketsec.domain.model.InputFormat
import com.aucorp.pocketsec.domain.validator.InputValidator
import com.aucorp.pocketsec.domain.validator.ValidationResult
import java.util.Locale

/**
 * Pure domain command policy for `penelope` (`penelope.py v0.21.0`).
 *
 * Strictly permits only safe listener/session-control flags (`-p`, `-i`, `-S`, `-C`, `-U`, `-O`, `-a`)
 * and rejects dangerous flags such as `-s`/`--serve`, `-e`/`--exec`, `-c`/`--connect`,
 * `-j`/`--jump`, `-dd`/`--dev-mode`, `-cu`/`--check-urls`, and `--config`.
 */
object PenelopeCommandPolicy {

    val ALLOWED_FLAGS: Set<String> = setOf(
        "-p",
        "-i",
        "-S",
        "-C",
        "-U",
        "-O",
        "-a",
    )

    val FORBIDDEN_FLAGS: Set<String> = setOf(
        "-s",
        "--serve",
        "-e",
        "--exec",
        "-c",
        "--connect",
        "-j",
        "--jump",
        "-dd",
        "--dev-mode",
        "-cu",
        "--check-urls",
        "--config",
        "-config",
        "--rc",
    )

    fun validatePort(rawPort: String?): Int {
        val trimmed = rawPort?.trim().orEmpty()
        if (trimmed.isEmpty()) {
            throw CommandBuildException.MissingRequiredParameterException("port")
        }
        val parsed = trimmed.toIntOrNull()
        if (parsed == null || parsed !in 1..65535) {
            throw CommandBuildException.InvalidInputException(
                parameterId = "port",
                reason = "Penelope listen port must be an integer between 1 and 65535 (got '$trimmed').",
            )
        }
        return parsed
    }

    fun validateInterface(rawInterface: String): String {
        val trimmed = rawInterface.trim()
        if (trimmed.contains('/')) {
            throw CommandBuildException.InvalidInputException(
                parameterId = "interface",
                reason = "Interface / bind address must not contain CIDR slashes.",
            )
        }
        return when (val res = InputValidator.validate(trimmed, InputFormat.IP_OR_HOST, allowLeadingDash = false)) {
            is ValidationResult.Valid -> res.value
            is ValidationResult.Invalid -> throw CommandBuildException.InvalidInputException(
                parameterId = "interface",
                reason = res.reason,
            )
        }
    }

    /**
     * Rejects any forbidden penelope flag (preserving case-sensitivity for allowed uppercase short
     * flags `-S`, `-C`, `-U`, `-O` while blocking lowercase `-s`, `-c`, `-e`, `-j`, `-dd`, `-cu`,
     * case variants of forbidden long/non-allowed flags, and any unsupported flag or `flag=value`).
     */
    fun rejectForbiddenFlags(tokens: List<String>) {
        for (token in tokens) {
            val trimmed = token.trim()
            if (!trimmed.startsWith("-")) continue

            val flagPart = trimmed.substringBefore('=').trim()
            val lowerFlag = flagPart.lowercase(Locale.ROOT)
            if (flagPart in FORBIDDEN_FLAGS || (flagPart !in ALLOWED_FLAGS && lowerFlag in FORBIDDEN_FLAGS)) {
                throw CommandBuildException.InvalidInputException(
                    parameterId = "penelope",
                    reason = "Penelope flag '$flagPart' is disallowed for safety.",
                )
            }
            if (trimmed !in ALLOWED_FLAGS) {
                throw CommandBuildException.InvalidInputException(
                    parameterId = "penelope",
                    reason = "Unsupported Penelope flag '$trimmed'.",
                )
            }
        }
    }

    fun buildArgv(
        validatedValues: Map<String, String>,
        activeToggles: Set<String>,
    ): List<String> {
        val port = validatePort(validatedValues["port"])
        val bindInterface = validatedValues["interface"]?.trim()?.takeIf { it.isNotEmpty() }
            ?.let(::validateInterface)

        val args = ArrayList<String>(10)
        args.add("penelope")
        args.add("-p")
        args.add(port.toString())
        if (bindInterface != null) {
            args.add("-i")
            args.add(bindInterface)
        }
        if ("single_session" in activeToggles) args.add("-S")
        if ("no_attach" in activeToggles) args.add("-C")
        if ("no_upgrade" in activeToggles) args.add("-U")
        if ("oscp_safe" in activeToggles) args.add("-O")
        if ("show_payloads" in activeToggles) args.add("-a")

        rejectForbiddenFlags(args.drop(1))
        return args.toList()
    }
}
