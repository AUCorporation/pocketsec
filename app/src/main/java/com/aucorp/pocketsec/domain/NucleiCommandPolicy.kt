package com.aucorp.pocketsec.domain

import com.aucorp.pocketsec.core.ExecutionMode
import com.aucorp.pocketsec.domain.model.InputFormat
import com.aucorp.pocketsec.domain.model.ToolManifest
import com.aucorp.pocketsec.domain.validator.InputValidator
import com.aucorp.pocketsec.domain.validator.ValidationResult
import java.util.Locale

/**
 * Pure domain command policy for `nuclei` enforcing offline template confinement, strict low-RAM
 * rate/concurrency bounds, `-duc -nc -jsonl` flags, and unconditional rejection of `-code`,
 * `-headless`, `-update`, `-config`, and remote template URL flags.
 */
object NucleiCommandPolicy {

    const val DEFAULT_TEMPLATES_DIR: String = "/usr/share/nuclei-templates"
    const val DEFAULT_CONCURRENCY: Int = 10
    const val DEFAULT_BULK_SIZE: Int = 10
    const val DEFAULT_RATE_LIMIT: Int = 30
    const val DEFAULT_TIMEOUT_SECONDS: Int = 5
    const val DEFAULT_RETRIES: Int = 1

    const val MIN_CONCURRENCY: Int = 1
    const val MAX_CONCURRENCY: Int = 50
    const val MIN_BULK_SIZE: Int = 1
    const val MAX_BULK_SIZE: Int = 50
    const val MIN_RATE_LIMIT: Int = 1
    const val MAX_RATE_LIMIT: Int = 150
    const val MIN_TIMEOUT_SECONDS: Int = 1
    const val MAX_TIMEOUT_SECONDS: Int = 30
    const val MIN_RETRIES: Int = 0
    const val MAX_RETRIES: Int = 3
    const val MAX_TAGS: Int = 20

    val ALLOWED_SEVERITIES: Set<String> = setOf(
        "info",
        "low",
        "medium",
        "high",
        "critical",
    )

    val FORBIDDEN_FLAGS: Set<String> = setOf(
        "-code",
        "--code",
        "-headless",
        "--headless",
        "-update",
        "--update",
        "-ut",
        "-update-templates",
        "--update-templates",
        "-config",
        "--config",
        "-rc",
        "-report-config",
        "-turl",
        "-template-url",
        "-ud",
        "-update-directory",
    )

    private val ALLOWED_PATH_CHARS_REGEX = Regex("^[a-zA-Z0-9._/-]+$")
    private val TAG_TOKEN_REGEX = Regex("^[a-z0-9_-]{1,64}$")

    /**
     * Validates a Nuclei template path (`-t`): strictly permits paths confined under
     * `/usr/share/nuclei-templates` (root directory, subdirectory, or `.yaml`/`.yml`) OR
     * SAF/workspace `.yaml`/`.yml` files strictly inside `/work/`.
     */
    fun validateTemplatePath(rawPath: String): String {
        val trimmed = rawPath.trim()
        if (trimmed.isEmpty()) {
            throw CommandBuildException.InvalidInputException(
                parameterId = "template_path",
                reason = "Template path must not be blank.",
            )
        }
        if (InputValidator.containsForbiddenCharacters(trimmed) || trimmed.any(Char::isWhitespace)) {
            throw CommandBuildException.InvalidInputException(
                parameterId = "template_path",
                reason = "Template path contains forbidden characters or whitespace.",
            )
        }
        if (trimmed.startsWith("-")) {
            throw CommandBuildException.InvalidInputException(
                parameterId = "template_path",
                reason = "Template path must not start with '-'.",
            )
        }
        if (trimmed.contains('\\') || !ALLOWED_PATH_CHARS_REGEX.matches(trimmed)) {
            throw CommandBuildException.InvalidInputException(
                parameterId = "template_path",
                reason = "Template path contains disallowed characters.",
            )
        }

        val normalized = trimmed.trimEnd('/')
        val segments = normalized.split('/')
        if (!normalized.startsWith("/") || segments.drop(1).any { it.isEmpty() || it == "." || it == ".." }) {
            throw CommandBuildException.InvalidInputException(
                parameterId = "template_path",
                reason = "Template path must be a canonical absolute path without '..' or '.' segments.",
            )
        }

        val inTemplatesDir = normalized == DEFAULT_TEMPLATES_DIR ||
            normalized.startsWith("$DEFAULT_TEMPLATES_DIR/")
        if (inTemplatesDir) {
            return normalized
        }

        val inWorkspace = normalized.startsWith("/work/") && normalized.length > "/work/".length
        val isYaml = normalized.endsWith(".yaml", ignoreCase = true) ||
            normalized.endsWith(".yml", ignoreCase = true)
        if (inWorkspace && isYaml) {
            return normalized
        }

        throw CommandBuildException.InvalidInputException(
            parameterId = "template_path",
            reason = "Template path must be inside $DEFAULT_TEMPLATES_DIR or a .yaml/.yml file inside /work/.",
        )
    }

    /**
     * Validates a comma-separated severity allowlist (`info,low,medium,high,critical`), returning
     * a normalized lowercase deduplicated CSV string.
     */
    fun validateSeverity(raw: String): String {
        if (InputValidator.containsForbiddenCharacters(raw)) {
            throw CommandBuildException.InvalidInputException(
                parameterId = "severity",
                reason = "Severity contains forbidden characters.",
            )
        }
        val trimmed = raw.trim()
        if (trimmed.startsWith("-")) {
            throw CommandBuildException.InvalidInputException(
                parameterId = "severity",
                reason = "Severity must not start with '-'.",
            )
        }
        val tokens = trimmed.split(',').map { it.trim().lowercase(Locale.ROOT) }.filter { it.isNotEmpty() }
        if (tokens.isEmpty()) {
            throw CommandBuildException.InvalidInputException(
                parameterId = "severity",
                reason = "Severity must specify at least one level from ${ALLOWED_SEVERITIES.joinToString()}.",
            )
        }
        val deduped = LinkedHashSet<String>(tokens.size)
        for (token in tokens) {
            if (token !in ALLOWED_SEVERITIES) {
                throw CommandBuildException.InvalidInputException(
                    parameterId = "severity",
                    reason = "Unsupported Nuclei severity '$token' (allowed: ${ALLOWED_SEVERITIES.joinToString()}).",
                )
            }
            deduped.add(token)
        }
        return deduped.joinToString(",")
    }

    /**
     * Validates comma-separated Nuclei tags (`^[a-z0-9_-]{1,64}$`, max 20 tags).
     */
    fun validateTags(raw: String): String {
        if (InputValidator.containsForbiddenCharacters(raw)) {
            throw CommandBuildException.InvalidInputException(
                parameterId = "tags",
                reason = "Tags contain forbidden characters.",
            )
        }
        val trimmed = raw.trim()
        if (trimmed.startsWith("-")) {
            throw CommandBuildException.InvalidInputException(
                parameterId = "tags",
                reason = "Tags must not start with '-'.",
            )
        }
        val tokens = trimmed.split(',').map { it.trim().lowercase(Locale.ROOT) }.filter { it.isNotEmpty() }
        if (tokens.isEmpty()) {
            throw CommandBuildException.InvalidInputException(
                parameterId = "tags",
                reason = "Tags must contain at least one valid tag.",
            )
        }
        if (tokens.size > MAX_TAGS) {
            throw CommandBuildException.InvalidInputException(
                parameterId = "tags",
                reason = "Too many Nuclei tags (${tokens.size}, max $MAX_TAGS).",
            )
        }
        val deduped = LinkedHashSet<String>(tokens.size)
        for (token in tokens) {
            if (!TAG_TOKEN_REGEX.matches(token)) {
                throw CommandBuildException.InvalidInputException(
                    parameterId = "tags",
                    reason = "Invalid Nuclei tag '$token': must match ^[a-z0-9_-]{1,64}$.",
                )
            }
            deduped.add(token)
        }
        return deduped.joinToString(",")
    }

    /**
     * Rejects any forbidden Nuclei CLI flag (exact token or `flag=value`, case-insensitive).
     */
    fun rejectForbiddenFlags(tokens: List<String>) {
        for (token in tokens) {
            val normalized = token.substringBefore('=').trim().lowercase(Locale.ROOT)
            if (normalized in FORBIDDEN_FLAGS) {
                throw CommandBuildException.InvalidInputException(
                    parameterId = "nuclei",
                    reason = "Nuclei flag '$normalized' is strictly disallowed for security and offline safety.",
                )
            }
        }
    }

    /**
     * Returns true when [rawTemplatePath] is omitted or references [DEFAULT_TEMPLATES_DIR]
     * (meaning the optional `nuclei-templates` resource pack must be installed).
     */
    fun requiresTemplatesPack(rawTemplatePath: String?): Boolean {
        val normalized = rawTemplatePath?.trim()?.trimEnd('/').orEmpty()
        return normalized.isEmpty() ||
            normalized == DEFAULT_TEMPLATES_DIR ||
            normalized.startsWith("$DEFAULT_TEMPLATES_DIR/")
    }

    fun buildArgv(
        manifest: ToolManifest,
        values: Map<String, Any?>,
        executionMode: ExecutionMode,
        templatesInstalled: Boolean = true,
    ): List<String> {
        require(manifest.id == "nuclei") {
            "NucleiCommandPolicy only supports the 'nuclei' manifest (got '${manifest.id}')."
        }
        val rawTemplate = values["template_path"]?.toString()?.trim().orEmpty()
        if (!templatesInstalled && requiresTemplatesPack(rawTemplate)) {
            throw CommandBuildException.InvalidInputException(
                parameterId = "template_path",
                reason = "Select a custom .yaml template or install Nuclei Templates from Store before running.",
            )
        }
        return SafeCommandBuilder.build(
            manifest = manifest,
            values = values,
            executionMode = executionMode,
        )
    }

    internal fun assembleValidatedArgv(
        validatedValues: Map<String, String>,
        templatesInstalled: Boolean = true,
    ): List<String> {
        val targetUrl = validatedValues["target_url"]?.trim()?.takeIf { it.isNotEmpty() }
        val targetList = validatedValues["target_list"]?.trim()?.takeIf { it.isNotEmpty() }
        if (targetUrl == null && targetList == null) {
            throw CommandBuildException.MissingRequiredParameterException(
                parameterId = "target_url",
                customMessage = "Either Target URL (-u) or Target List (-l) must be provided.",
            )
        }
        if (targetUrl != null && targetList != null) {
            throw CommandBuildException.ConflictingParametersException("target_url", "target_list")
        }

        val rawTemplate = validatedValues["template_path"]?.trim()?.takeIf { it.isNotEmpty() }
        if (!templatesInstalled && requiresTemplatesPack(rawTemplate)) {
            throw CommandBuildException.InvalidInputException(
                parameterId = "template_path",
                reason = "Select a custom .yaml template or install Nuclei Templates from Store before running.",
            )
        }
        val effectiveTemplate = rawTemplate?.let(::validateTemplatePath) ?: DEFAULT_TEMPLATES_DIR

        val severity = validatedValues["severity"]?.trim()?.takeIf { it.isNotEmpty() }
            ?.let(::validateSeverity)
        val tags = validatedValues["tags"]?.trim()?.takeIf { it.isNotEmpty() }
            ?.let(::validateTags)

        val concurrency = parseBoundedInt(validatedValues["concurrency"], "concurrency", DEFAULT_CONCURRENCY, MIN_CONCURRENCY..MAX_CONCURRENCY)
        val bulkSize = parseBoundedInt(validatedValues["bulk_size"], "bulk_size", DEFAULT_BULK_SIZE, MIN_BULK_SIZE..MAX_BULK_SIZE)
        val rateLimit = parseBoundedInt(validatedValues["rate_limit"], "rate_limit", DEFAULT_RATE_LIMIT, MIN_RATE_LIMIT..MAX_RATE_LIMIT)
        val timeout = parseBoundedInt(validatedValues["timeout"], "timeout", DEFAULT_TIMEOUT_SECONDS, MIN_TIMEOUT_SECONDS..MAX_TIMEOUT_SECONDS)
        val retries = parseBoundedInt(validatedValues["retries"], "retries", DEFAULT_RETRIES, MIN_RETRIES..MAX_RETRIES)

        val args = ArrayList<String>(24)
        args.add("nuclei")
        args.add("-duc")
        args.add("-nc")
        args.add("-jsonl")
        if (targetUrl != null) {
            val validUrl = when (val res = InputValidator.validate(targetUrl, InputFormat.URL, allowLeadingDash = false)) {
                is ValidationResult.Valid -> res.value
                is ValidationResult.Invalid -> throw CommandBuildException.InvalidInputException("target_url", res.reason)
            }
            args.add("-u")
            args.add(validUrl)
        } else if (targetList != null) {
            val validList = when (val res = InputValidator.validate(targetList, InputFormat.FILE_PATH, allowLeadingDash = false)) {
                is ValidationResult.Valid -> res.value
                is ValidationResult.Invalid -> throw CommandBuildException.InvalidInputException("target_list", res.reason)
            }
            args.add("-l")
            args.add(validList)
        }
        args.add("-t")
        args.add(effectiveTemplate)
        if (severity != null) {
            args.add("-severity")
            args.add(severity)
        }
        if (tags != null) {
            args.add("-tags")
            args.add(tags)
        }
        args.add("-c")
        args.add(concurrency.toString())
        args.add("-bs")
        args.add(bulkSize.toString())
        args.add("-rl")
        args.add(rateLimit.toString())
        args.add("-timeout")
        args.add(timeout.toString())
        args.add("-retries")
        args.add(retries.toString())

        rejectForbiddenFlags(args.drop(1))
        return args.toList()
    }

    private fun parseBoundedInt(
        raw: String?,
        parameterId: String,
        defaultValue: Int,
        range: IntRange,
    ): Int {
        val trimmed = raw?.trim().orEmpty()
        if (trimmed.isEmpty()) return defaultValue
        val parsed = trimmed.toIntOrNull()
        if (parsed == null || parsed !in range) {
            throw CommandBuildException.InvalidInputException(
                parameterId = parameterId,
                reason = "Parameter '$parameterId' must be an integer between ${range.first} and ${range.last} (got '$trimmed').",
            )
        }
        return parsed
    }
}
