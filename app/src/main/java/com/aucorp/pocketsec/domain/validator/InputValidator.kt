package com.aucorp.pocketsec.domain.validator

import com.aucorp.pocketsec.domain.model.InputFormat
import com.aucorp.pocketsec.domain.model.ParameterType
import com.aucorp.pocketsec.domain.model.ToolParameter
import java.net.URI
import java.net.URISyntaxException
import java.util.Locale

/**
 * Result of validating a single user-provided parameter value.
 */
sealed class ValidationResult {
    data class Valid(val value: String) : ValidationResult()
    data class Invalid(val reason: String) : ValidationResult()
}

/**
 * Strict input validator preventing command injection, option injection, and path traversal.
 */
object InputValidator {

    private val SHELL_METACHARS: Set<Char> = setOf(';', '|', '&', '$', '`', '>', '<')
    private val URL_FORBIDDEN_METACHARS: Set<Char> = setOf(';', '|', '$', '`', '>', '<')
    private val IPV4_OCTET_REGEX = Regex("^(0|[1-9][0-9]{0,2})$")
    private val CIDR_V4_PREFIX_REGEX = Regex("^(0|[1-9]|[12][0-9]|3[0-2])$")
    private val CIDR_V6_PREFIX_REGEX = Regex("^(0|[1-9][0-9]{0,2})$")
    private val HEX_GROUP_REGEX = Regex("^[0-9a-fA-F]{1,4}$")
    private val HOSTNAME_LABEL_REGEX = Regex("^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$")
    private val DIGITS_ONLY_REGEX = Regex("^[0-9]+$")
    private val PORT_NUMBER_REGEX = Regex("^[1-9][0-9]{0,4}$")
    private val POSITIVE_OR_ZERO_INT_REGEX = Regex("^[0-9]+$")
    private val SIGNED_INT_REGEX = Regex("^-?[0-9]+$")
    private val WORDLIST_ALLOWED_CHARS_REGEX = Regex("^[a-zA-Z0-9._/-]+$")
    private val NETWORK_INTERFACE_REGEX = Regex("^[a-zA-Z0-9][a-zA-Z0-9._-]{0,14}$")
    private val HTTP_HEADER_NAME_REGEX = Regex("^[A-Za-z][A-Za-z0-9-]{0,63}$")
    private val MAC_ADDRESS_REGEX = Regex("^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$")
    private val CVE_ID_REGEX = Regex("^CVE-\\d{4}-\\d{4,7}$", RegexOption.IGNORE_CASE)

    private val ALLOWED_WORDLIST_PREFIXES: List<String> = listOf(
        "/usr/share/wordlists/",
        "/work/",
    )
    private const val WORKSPACE_FILE_PREFIX: String = "/work/"

    /**
     * Returns true if [value] contains any shell metacharacter, newline, NUL, or ISO control char.
     *
     * When [allowAmpersand] is true (reserved exclusively for validated `http://`/`https://` URL
     * query strings), `&` is deferred to [validateUrl] which verifies it only appears after `?`.
     */
    fun containsForbiddenCharacters(
        value: String,
        allowAmpersand: Boolean = false,
    ): Boolean {
        val disallowed = if (allowAmpersand) URL_FORBIDDEN_METACHARS else SHELL_METACHARS
        return value.any { ch ->
            ch == '\u0000' ||
                ch == '\n' ||
                ch == '\r' ||
                ch.isISOControl() ||
                ch in disallowed
        }
    }

    /**
     * Infers an [InputFormat] when a manifest parameter omits explicit `input_format`.
     */
    fun inferFormat(parameter: ToolParameter): InputFormat {
        parameter.inputFormat?.let { return it }
        return when {
            parameter.type == ParameterType.NUMBER -> InputFormat.INTEGER
            parameter.id == "target" -> InputFormat.IP_OR_HOST
            parameter.id == "ports" -> InputFormat.PORT_RANGE
            parameter.id.contains("url") -> InputFormat.URL
            parameter.id.contains("wordlist") -> InputFormat.WORDLIST_PATH
            parameter.id.contains("file") -> InputFormat.FILE_PATH
            parameter.id.contains("interface") -> InputFormat.NETWORK_INTERFACE
            parameter.id.contains("header") -> InputFormat.HTTP_HEADER
            parameter.id == "cve" -> InputFormat.CVE_ID
            else -> InputFormat.GENERIC
        }
    }

    /**
     * Validates [value] against [format] and global safety rules.
     *
     * When [allowLeadingDash] is false, values starting with `-` are rejected to prevent
     * CLI option injection (e.g., passing `--script=evil` as a positional argument).
     */
    fun validate(
        value: String,
        format: InputFormat,
        allowLeadingDash: Boolean = false,
    ): ValidationResult {
        val allowAmpersand = format == InputFormat.URL || format == InputFormat.HYDRA_FORM
        if (containsForbiddenCharacters(value, allowAmpersand = allowAmpersand)) {
            return ValidationResult.Invalid("Input contains forbidden shell metacharacters or control characters.")
        }
        if (value.isBlank()) {
            return ValidationResult.Invalid("Input must not be blank.")
        }
        if (!allowLeadingDash && value.trimStart().startsWith("-")) {
            return ValidationResult.Invalid("Input must not start with '-' (option injection is disallowed).")
        }

        return when (format) {
            InputFormat.IP_OR_HOST -> validateIpOrHost(value)
            InputFormat.HOST_OR_HOST_PORT -> validateHostOrHostPort(value)
            InputFormat.PORT_RANGE -> validatePortRange(value)
            InputFormat.URL -> validateUrl(value)
            InputFormat.FILE_PATH -> validateFilePath(value)
            InputFormat.WORDLIST_PATH -> validateWordlistPath(value)
            InputFormat.NETWORK_INTERFACE -> validateNetworkInterface(value)
            InputFormat.HTTP_HEADER -> validateHttpHeader(value)
            InputFormat.MAC_ADDRESS -> validateMacAddress(value)
            InputFormat.HYDRA_FORM -> validateHydraForm(value)
            InputFormat.CVE_ID -> validateCveId(value)
            InputFormat.INTEGER -> validateInteger(value, allowLeadingDash)
            InputFormat.GENERIC -> ValidationResult.Valid(value)
        }
    }

    private fun validateIpOrHost(value: String): ValidationResult {
        if (value.any(Char::isWhitespace)) {
            return ValidationResult.Invalid("Host or IP address must not contain whitespace.")
        }
        if (value.startsWith("-")) {
            return ValidationResult.Invalid("Host or IP address must not start with '-'.")
        }
        if (isValidIpv4(value, allowCidr = true) ||
            isValidIpv6(value, allowCidr = true) ||
            isValidHostname(value)
        ) {
            return ValidationResult.Valid(value)
        }
        return ValidationResult.Invalid("Invalid IPv4, IPv4 CIDR, IPv6, or RFC hostname: '$value'.")
    }

    private fun validatePortRange(value: String): ValidationResult {
        if (value.any(Char::isWhitespace)) {
            return ValidationResult.Invalid("Port specification must not contain whitespace.")
        }
        if (value.startsWith("-")) {
            return ValidationResult.Invalid("Port specification must not start with '-'.")
        }
        val tokens = value.split(',')
        if (tokens.isEmpty() || tokens.any { it.isEmpty() }) {
            return ValidationResult.Invalid("Port specification contains an empty entry.")
        }
        for (token in tokens) {
            if (token.contains('-')) {
                val bounds = token.split('-')
                if (bounds.size != 2) {
                    return ValidationResult.Invalid("Invalid port range '$token'.")
                }
                val start = parseValidPort(bounds[0])
                    ?: return ValidationResult.Invalid("Invalid start port in '$token'.")
                val end = parseValidPort(bounds[1])
                    ?: return ValidationResult.Invalid("Invalid end port in '$token'.")
                if (start > end) {
                    return ValidationResult.Invalid("Port range start must be <= end in '$token'.")
                }
            } else {
                parseValidPort(token)
                    ?: return ValidationResult.Invalid("Invalid port number '$token' (must be 1..65535).")
            }
        }
        return ValidationResult.Valid(value)
    }

    private fun parseValidPort(token: String): Int? {
        if (!PORT_NUMBER_REGEX.matches(token)) return null
        val port = token.toIntOrNull() ?: return null
        return port.takeIf { it in 1..65535 }
    }

    private fun validateUrl(value: String): ValidationResult {
        if (value.any(Char::isWhitespace)) {
            return ValidationResult.Invalid("URL must not contain whitespace.")
        }
        if (value.startsWith("-")) {
            return ValidationResult.Invalid("URL must not start with '-'.")
        }
        val queryStart = value.indexOf('?')
        val firstAmpersand = value.indexOf('&')
        if (firstAmpersand != -1 && (queryStart == -1 || firstAmpersand < queryStart)) {
            return ValidationResult.Invalid("Ampersand '&' is only permitted inside a URL query string after '?'.")
        }
        val uri = try {
            URI(value)
        } catch (_: URISyntaxException) {
            return ValidationResult.Invalid("Malformed URL syntax.")
        }
        val scheme = uri.scheme?.lowercase()
        if (scheme != "http" && scheme != "https") {
            return ValidationResult.Invalid("URL must use http:// or https:// scheme.")
        }
        val host = uri.host
        if (host.isNullOrBlank()) {
            return ValidationResult.Invalid("URL must contain a valid host.")
        }
        val hostValid = if (host.startsWith("[") && host.endsWith("]")) {
            isValidIpv6(host.substring(1, host.length - 1), allowCidr = false)
        } else {
            isValidIpv4(host, allowCidr = false) || isValidHostname(host)
        }
        if (!hostValid) {
            return ValidationResult.Invalid("URL contains an invalid host '$host'.")
        }
        if (uri.port != -1 && uri.port !in 1..65535) {
            return ValidationResult.Invalid("URL port must be between 1 and 65535.")
        }
        return ValidationResult.Valid(value)
    }

    private fun validateFilePath(value: String): ValidationResult {
        if (value.any(Char::isWhitespace)) {
            return ValidationResult.Invalid("File path must not contain whitespace.")
        }
        if (value.contains('\\') || !WORDLIST_ALLOWED_CHARS_REGEX.matches(value)) {
            return ValidationResult.Invalid("File path contains disallowed characters.")
        }
        if (!value.startsWith(WORKSPACE_FILE_PREFIX)) {
            return ValidationResult.Invalid("File path must be inside /work/.")
        }
        if (value.length <= WORKSPACE_FILE_PREFIX.length || value.endsWith("/")) {
            return ValidationResult.Invalid("File path must reference a file, not a directory.")
        }
        val segments = value.split('/')
        // segments[0] is empty due to leading '/'; disallow empty inner segments ('//'), '.' and '..'.
        // Hidden directories such as '.ephemeral' remain allowed because they are neither '.' nor '..'.
        if (segments.drop(1).any { it.isEmpty() || it == "." || it == ".." }) {
            return ValidationResult.Invalid("File path must be canonical without '..', '.', or empty segments.")
        }
        return ValidationResult.Valid(value)
    }

    private fun validateWordlistPath(value: String): ValidationResult {
        if (value.any(Char::isWhitespace)) {
            return ValidationResult.Invalid("Wordlist path must not contain whitespace.")
        }
        if (value.contains('\\') || !WORDLIST_ALLOWED_CHARS_REGEX.matches(value)) {
            return ValidationResult.Invalid("Wordlist path contains disallowed characters.")
        }
        val matchedPrefix = ALLOWED_WORDLIST_PREFIXES.firstOrNull { value.startsWith(it) }
            ?: return ValidationResult.Invalid(
                "Wordlist path must be inside /usr/share/wordlists/ or /work/."
            )
        if (value.length <= matchedPrefix.length || value.endsWith("/")) {
            return ValidationResult.Invalid("Wordlist path must reference a file, not a directory.")
        }
        val segments = value.split('/')
        // segments[0] is empty due to leading '/'; disallow empty inner segments ('//'), '.' and '..'.
        if (segments.drop(1).any { it.isEmpty() || it == "." || it == ".." }) {
            return ValidationResult.Invalid("Wordlist path must be canonical without '..', '.', or empty segments.")
        }
        return ValidationResult.Valid(value)
    }

    private fun validateNetworkInterface(value: String): ValidationResult {
        if (value.any(Char::isWhitespace)) {
            return ValidationResult.Invalid("Network interface name must not contain whitespace.")
        }
        if (value.contains("..") || value.contains('/') || value.contains('\\')) {
            return ValidationResult.Invalid("Network interface name must not contain path separators or '..'.")
        }
        if (!NETWORK_INTERFACE_REGEX.matches(value)) {
            return ValidationResult.Invalid(
                "Network interface name must be 1–15 chars matching ^[a-zA-Z0-9][a-zA-Z0-9._-]{0,14}$."
            )
        }
        return ValidationResult.Valid(value)
    }

    private fun validateHttpHeader(value: String): ValidationResult {
        if (containsForbiddenCharacters(value, allowAmpersand = false)) {
            return ValidationResult.Invalid(
                "HTTP header contains forbidden control characters or shell metacharacters."
            )
        }
        val trimmed = value.trim()
        val colonIndex = trimmed.indexOf(':')
        if (colonIndex <= 0) {
            return ValidationResult.Invalid(
                "HTTP header must follow 'Header-Name: value' format."
            )
        }
        val headerName = trimmed.substring(0, colonIndex)
        if (!HTTP_HEADER_NAME_REGEX.matches(headerName)) {
            return ValidationResult.Invalid(
                "Invalid HTTP header name '$headerName' (must match ^[A-Za-z][A-Za-z0-9-]{0,63}$)."
            )
        }
        val headerValue = trimmed.substring(colonIndex + 1).trim()
        if (headerValue.isEmpty()) {
            return ValidationResult.Invalid(
                "HTTP header value after ':' must not be blank."
            )
        }
        return ValidationResult.Valid(trimmed)
    }

    private fun validateHostOrHostPort(value: String): ValidationResult {
        if (value.any(Char::isWhitespace)) {
            return ValidationResult.Invalid("Target host or host:port must not contain whitespace.")
        }
        if (value.startsWith("-")) {
            return ValidationResult.Invalid("Target host or host:port must not start with '-'.")
        }
        if (value.startsWith("[")) {
            val closeBracket = value.indexOf(']')
            if (closeBracket <= 1) {
                return ValidationResult.Invalid("Malformed bracketed IPv6 target '$value'.")
            }
            val ipv6 = value.substring(1, closeBracket)
            if (!isValidIpv6(ipv6, allowCidr = false)) {
                return ValidationResult.Invalid("Invalid IPv6 address '$ipv6' in '$value'.")
            }
            val remainder = value.substring(closeBracket + 1)
            if (remainder.isEmpty()) {
                return ValidationResult.Valid(value)
            }
            if (!remainder.startsWith(":") || parseValidPort(remainder.substring(1)) == null) {
                return ValidationResult.Invalid("Invalid port in target '$value' (must be 1..65535).")
            }
            return ValidationResult.Valid(value)
        }
        if (isValidIpv4(value, allowCidr = false) ||
            isValidIpv6(value, allowCidr = false) ||
            isValidHostname(value)
        ) {
            return ValidationResult.Valid(value)
        }
        val colonIndex = value.indexOf(':')
        if (colonIndex > 0 && value.indexOf(':', colonIndex + 1) == -1) {
            val host = value.substring(0, colonIndex)
            val portStr = value.substring(colonIndex + 1)
            val hostValid = isValidIpv4(host, allowCidr = false) || isValidHostname(host)
            if (hostValid && parseValidPort(portStr) != null) {
                return ValidationResult.Valid(value)
            }
        }
        return ValidationResult.Invalid(
            "Invalid host or host:port '$value' (expected hostname, IP, host:port, or [ipv6]:port)."
        )
    }

    private fun validateMacAddress(value: String): ValidationResult {
        if (value.any(Char::isWhitespace)) {
            return ValidationResult.Invalid("MAC address must not contain whitespace.")
        }
        if (value.startsWith("-")) {
            return ValidationResult.Invalid("MAC address must not start with '-'.")
        }
        if (!MAC_ADDRESS_REGEX.matches(value)) {
            return ValidationResult.Invalid(
                "Invalid MAC address '$value' (expected AA:BB:CC:DD:EE:FF)."
            )
        }
        return ValidationResult.Valid(value)
    }

    private fun validateHydraForm(value: String): ValidationResult {
        if (containsForbiddenCharacters(value, allowAmpersand = true)) {
            return ValidationResult.Invalid(
                "Hydra service argument contains forbidden shell metacharacters or control characters."
            )
        }
        if (value.any(Char::isWhitespace)) {
            return ValidationResult.Invalid("Hydra service argument must not contain whitespace.")
        }
        if (value.startsWith("-")) {
            return ValidationResult.Invalid("Hydra service argument must not start with '-'.")
        }
        if (value.contains("&&")) {
            return ValidationResult.Invalid("Hydra service argument must not contain '&&'.")
        }
        if (!value.contains(':') && !value.startsWith('/')) {
            return ValidationResult.Invalid(
                "Hydra service argument must start with '/' or contain ':' (e.g., '/login:user=^USER^&pass=^PASS^:F=Invalid')."
            )
        }
        return ValidationResult.Valid(value)
    }

    private fun validateCveId(value: String): ValidationResult {
        if (value.any(Char::isWhitespace)) {
            return ValidationResult.Invalid("CVE ID must not contain whitespace.")
        }
        if (value.startsWith("-")) {
            return ValidationResult.Invalid("CVE ID must not start with '-'.")
        }
        if (!CVE_ID_REGEX.matches(value)) {
            return ValidationResult.Invalid("Invalid CVE ID '$value' (expected CVE-YYYY-NNNN).")
        }
        return ValidationResult.Valid(value.uppercase(Locale.US))
    }

    private fun validateInteger(value: String, allowNegative: Boolean): ValidationResult {
        if (value.any(Char::isWhitespace)) {
            return ValidationResult.Invalid("Integer value must not contain whitespace.")
        }
        val regex = if (allowNegative) SIGNED_INT_REGEX else POSITIVE_OR_ZERO_INT_REGEX
        if (!regex.matches(value) || value.toLongOrNull() == null) {
            return ValidationResult.Invalid("Value '$value' is not a valid base-10 integer.")
        }
        return ValidationResult.Valid(value)
    }

    internal fun isValidIpv4(value: String, allowCidr: Boolean): Boolean {
        val parts = value.split('/')
        if (parts.size > 2) return false
        if (parts.size == 2) {
            if (!allowCidr) return false
            if (!CIDR_V4_PREFIX_REGEX.matches(parts[1])) return false
        }
        val octets = parts[0].split('.')
        if (octets.size != 4) return false
        return octets.all { octet ->
            val valueInt = octet.toIntOrNull()
            IPV4_OCTET_REGEX.matches(octet) && valueInt != null && valueInt in 0..255
        }
    }

    internal fun isValidIpv6(value: String, allowCidr: Boolean): Boolean {
        val parts = value.split('/')
        if (parts.size > 2) return false
        if (parts.size == 2) {
            if (!allowCidr) return false
            val prefixStr = parts[1]
            if (!CIDR_V6_PREFIX_REGEX.matches(prefixStr)) return false
            val prefix = prefixStr.toIntOrNull() ?: return false
            if (prefix !in 0..128) return false
        }

        val addr = parts[0]
        if (!addr.contains(':') || addr.contains(":::")) return false

        val halves = addr.split("::")
        if (halves.size > 2) return false

        fun parseGroups(segment: String, allowIpv4Tail: Boolean): Int? {
            if (segment.isEmpty()) return 0
            val groups = segment.split(':')
            if (groups.any { it.isEmpty() }) return null
            var count = 0
            for (i in groups.indices) {
                val group = groups[i]
                if (allowIpv4Tail && i == groups.lastIndex && group.contains('.')) {
                    if (!isValidIpv4(group, allowCidr = false)) return null
                    count += 2
                } else {
                    if (!HEX_GROUP_REGEX.matches(group)) return null
                    count += 1
                }
            }
            return count
        }

        return if (halves.size == 2) {
            val leftCount = parseGroups(halves[0], allowIpv4Tail = false) ?: return false
            val rightCount = parseGroups(halves[1], allowIpv4Tail = true) ?: return false
            (leftCount + rightCount) < 8
        } else {
            val totalCount = parseGroups(halves[0], allowIpv4Tail = true) ?: return false
            totalCount == 8
        }
    }

    internal fun isValidHostname(value: String): Boolean {
        if (value.isEmpty() || value.length > 253 || value.contains('/')) return false
        val labels = value.split('.')
        if (labels.any { it.isEmpty() || !HOSTNAME_LABEL_REGEX.matches(it) }) return false
        // Per RFC 1123 / RFC 3696, reject all-numeric top-level / single labels
        // so malformed IPv4 addresses like "999.999.999.999" are never accepted as hostnames.
        if (DIGITS_ONLY_REGEX.matches(labels.last())) return false
        return true
    }
}
