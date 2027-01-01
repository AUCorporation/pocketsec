package com.aucorp.pocketsec.core.execution

/**
 * Pure-JVM detector for active interactive password/passphrase/PIN/OTP prompts.
 *
 * Designed to inspect ONLY the latest active trailing line (never historical committed lines)
 * as a defense-in-depth companion to canonical PTY `ECHO=0 && ICANON=1` detection so nested
 * remote prompts (for example `sudo` or `sftp` over raw-mode `ssh`) still trigger secret input
 * masking without sticking once the remote tool returns to a normal prompt.
 */
object InteractivePasswordPromptDetector {

    private const val MAX_PROMPT_LINE_LENGTH: Int = 256

    private val PASSWORD_PROMPT_PATTERNS: List<Regex> = listOf(
        Regex("""^.{1,160}'s\s+password:$""", RegexOption.IGNORE_CASE),
        Regex("""^password:$""", RegexOption.IGNORE_CASE),
        Regex("""^enter\s+(?:your\s+)?password(?:\s+for\s+.{1,120})?:$""", RegexOption.IGNORE_CASE),
        Regex("""^(?:\[sudo\]\s+)?password\s+for\s+.{1,120}:$""", RegexOption.IGNORE_CASE),
        Regex("""^(?:enter\s+)?passphrase(?:\s+for\s+.{1,160})?:$""", RegexOption.IGNORE_CASE),
        Regex("""^verification\s+code:$""", RegexOption.IGNORE_CASE),
        Regex("""^(?:enter\s+)?(?:one[- ]time\s+password|otp|2fa\s+code|totp\s+code):$""", RegexOption.IGNORE_CASE),
        Regex("""^(?:enter\s+)?pin(?:\s+code)?(?:\s+for\s+.{1,120})?:$""", RegexOption.IGNORE_CASE),
        Regex(
            """^(?:(?:current|old|new|retype\s+new|confirm\s+new|confirm|re-?enter|root|sudo|ssh|login|account|database|db|smb|sftp)\s+)+password(?:\s+for\s+.{1,120})?:$""",
            RegexOption.IGNORE_CASE,
        ),
    )

    /**
     * Returns `true` strictly when [line] (ANSI-stripped and trimmed) ends with `:` and matches
     * a known password, passphrase, PIN, or OTP prompt.
     */
    fun isPasswordPromptLine(line: String): Boolean {
        if (line.isEmpty()) return false
        val cleaned = AnsiSanitizer.sanitizeLine(line) ?: return false
        val trimmed = cleaned.trim()
        if (trimmed.isEmpty() || trimmed.length > MAX_PROMPT_LINE_LENGTH || !trimmed.endsWith(':')) {
            return false
        }
        return PASSWORD_PROMPT_PATTERNS.any { pattern -> pattern.matches(trimmed) }
    }
}
