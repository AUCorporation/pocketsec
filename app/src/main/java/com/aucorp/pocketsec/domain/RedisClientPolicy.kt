package com.aucorp.pocketsec.domain

import com.aucorp.pocketsec.domain.validator.InputValidator

/**
 * Pure domain policy governing safe `redis-cli` authentication environment propagation and
 * subcommand tokenization (never emitting `-a`/`--pass` in argv and never invoking a shell).
 */
object RedisClientPolicy {

    const val ENV_REDISCLI_AUTH: String = "REDISCLI_AUTH"
    const val REDACTED_REDIS_AUTH_ENV: String = "REDISCLI_AUTH=[redacted REDISCLI_AUTH]"

    private val WHITESPACE_REGEX = Regex("\\s+")
    private val FLAG_OPTION_TOKEN_REGEX = Regex("^-{1,2}[A-Za-z].*$")
    private val FORBIDDEN_COMMAND_CHARS: Set<Char> = setOf(
        ';',
        '|',
        '&',
        '`',
        '$',
        '(',
        ')',
        '<',
        '>',
        '\\',
        '"',
        '\'',
    )

    /**
     * Validates a Redis authentication password for `REDISCLI_AUTH` env propagation without ever
     * echoing the password value in error messages.
     */
    fun validateAuthPassword(password: String): String {
        require(
            password.none { ch -> ch == '\u0000' || ch == '\r' || ch == '\n' || ch.isISOControl() }
        ) {
            "Redis password must not contain newlines, NUL bytes, or control characters."
        }
        return password
    }

    /**
     * Builds the allowlisted guest environment map for `redis-cli` authentication.
     */
    fun buildEnvironment(password: String?): Map<String, String> {
        if (password.isNullOrEmpty()) return emptyMap()
        return mapOf(ENV_REDISCLI_AUTH to validateAuthPassword(password))
    }

    /**
     * Safely splits a space-separated Redis subcommand (e.g. `"INFO server"`, `"KEYS *"`,
     * `"LRANGE items 0 -1"`) into literal argv tokens while rejecting shell metacharacters,
     * control characters, and CLI flag injection (`-a`, `--pass`, `--eval`, etc.).
     */
    fun tokenizeCommand(raw: String): List<String> {
        if (InputValidator.containsForbiddenCharacters(raw) || raw.any { it in FORBIDDEN_COMMAND_CHARS }) {
            throw IllegalArgumentException(
                "Redis command contains forbidden shell metacharacters, quotes, or control characters."
            )
        }
        val trimmed = raw.trim()
        require(trimmed.isNotEmpty()) { "Redis command must not be blank." }

        val tokens = trimmed.split(WHITESPACE_REGEX).filter { it.isNotEmpty() }
        require(tokens.isNotEmpty()) { "Redis command must not be blank." }
        require(!tokens.first().startsWith("-")) {
            "Redis command must not start with '-' (option injection is disallowed)."
        }
        for (token in tokens) {
            require(!FLAG_OPTION_TOKEN_REGEX.matches(token)) {
                "Redis command token '$token' looks like a CLI flag option and is disallowed."
            }
        }
        return tokens.toList()
    }

    /**
     * Formats a safe Live Command Preview string with `REDISCLI_AUTH` strictly redacted.
     */
    fun formatDisplayCommand(argv: List<String>, hasPassword: Boolean): String {
        val base = argv.joinToString(" ")
        return if (hasPassword) {
            if (base.isBlank()) REDACTED_REDIS_AUTH_ENV else "$REDACTED_REDIS_AUTH_ENV $base"
        } else {
            base
        }
    }
}
