package com.aucorp.pocketsec.domain

import com.aucorp.pocketsec.core.ExecutionMode
import com.aucorp.pocketsec.domain.model.InputFormat
import com.aucorp.pocketsec.domain.model.ModuleType
import com.aucorp.pocketsec.domain.model.ParameterType
import com.aucorp.pocketsec.domain.model.ToolManifest
import com.aucorp.pocketsec.domain.model.ToolParameter
import com.aucorp.pocketsec.domain.model.ToolPreset
import com.aucorp.pocketsec.domain.model.ValueSeparator
import com.aucorp.pocketsec.domain.validator.InputValidator
import com.aucorp.pocketsec.domain.validator.ValidationResult
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull

/**
 * Typed exceptions thrown when a manifest command cannot be safely constructed.
 */
sealed class CommandBuildException(message: String) : IllegalArgumentException(message) {
    class InvalidManifestException(message: String) : CommandBuildException(message)

    class UnknownParameterException(val parameterId: String) :
        CommandBuildException("Unknown parameter '$parameterId'.")

    class MissingRequiredParameterException(
        val parameterId: String,
        customMessage: String? = null,
    ) : CommandBuildException(customMessage ?: "Required parameter '$parameterId' is missing.")

    class RootRequiredException(
        val parameterId: String,
        val parameterLabel: String,
    ) : CommandBuildException(
        "Parameter '$parameterLabel' ($parameterId) requires ROOT execution mode."
    )

    class ConflictingParametersException(
        val parameterId: String,
        val conflictingParameterId: String,
    ) : CommandBuildException(
        "Parameter '$parameterId' conflicts with '$conflictingParameterId'."
    )

    class InvalidInputException(
        val parameterId: String,
        val reason: String,
    ) : CommandBuildException("Invalid value for '$parameterId': $reason")
}

/**
 * Builds validated `List<String>` argument vectors directly from declarative [ToolManifest] specs.
 *
 * Never constructs shell command strings or invokes `sh -c`.
 */
object SafeCommandBuilder {

    private val BINARY_REGEX = Regex("^[a-zA-Z0-9][a-zA-Z0-9._-]*$")
    private val FLAG_REGEX = Regex("^-{1,2}[a-zA-Z0-9][a-zA-Z0-9_-]*$")

    /**
     * Builds an immutable argv list starting with [manifest.binary], followed by flags and
     * positional arguments, strictly enforcing required fields, root locks, conflict rules,
     * select allowlists, and [InputValidator] checks.
     *
     * Any parameter ID in [suppressedParameterIds] is excluded from argv emission without mutating
     * the caller's underlying [values] map (used e.g. to bypass `radare2`'s `-q` in Interactive
     * Terminal Mode).
     */
    fun build(
        manifest: ToolManifest,
        values: Map<String, Any?>,
        executionMode: ExecutionMode,
        suppressedParameterIds: Set<String> = emptySet(),
    ): List<String> {
        if (manifest.moduleType == ModuleType.RESOURCE) {
            throw CommandBuildException.InvalidManifestException(
                "Module '${manifest.id}' is a non-executable resource pack and cannot be executed."
            )
        }
        val binary = manifest.binary?.takeIf { it.isNotBlank() }
            ?: throw CommandBuildException.InvalidManifestException(
                "Executable tool manifest '${manifest.id}' must declare a non-blank binary."
            )
        validateBinary(binary)

        val parametersById = LinkedHashMap<String, ToolParameter>(manifest.parameters.size)
        val usedPositions = HashSet<Int>()
        for (parameter in manifest.parameters) {
            if (parametersById.put(parameter.id, parameter) != null) {
                throw CommandBuildException.InvalidManifestException(
                    "Duplicate parameter id '${parameter.id}' in manifest '${manifest.id}'."
                )
            }
            val position = parameter.position
            if (position != null) {
                if (position < 1) {
                    throw CommandBuildException.InvalidManifestException(
                        "Parameter '${parameter.id}' in manifest '${manifest.id}' must have position >= 1 (got $position)."
                    )
                }
                if (parameter.flag != null) {
                    throw CommandBuildException.InvalidManifestException(
                        "Parameter '${parameter.id}' in manifest '${manifest.id}' cannot specify both flag and position."
                    )
                }
                if (parameter.type == ParameterType.TOGGLE) {
                    throw CommandBuildException.InvalidManifestException(
                        "Toggle parameter '${parameter.id}' in manifest '${manifest.id}' cannot specify position."
                    )
                }
                if (!usedPositions.add(position)) {
                    throw CommandBuildException.InvalidManifestException(
                        "Duplicate positional index $position in manifest '${manifest.id}'."
                    )
                }
            }
            if (parameter.valueSeparator == ValueSeparator.EQUALS) {
                val flag = parameter.flag
                if (flag.isNullOrBlank()) {
                    throw CommandBuildException.InvalidManifestException(
                        "Parameter '${parameter.id}' in manifest '${manifest.id}' with value_separator='=' must declare a non-blank flag."
                    )
                }
                if (flag.endsWith("=")) {
                    throw CommandBuildException.InvalidManifestException(
                        "Parameter '${parameter.id}' in manifest '${manifest.id}' with value_separator='=' must not end flag '$flag' with '='."
                    )
                }
                if (parameter.type == ParameterType.TOGGLE) {
                    throw CommandBuildException.InvalidManifestException(
                        "Toggle parameter '${parameter.id}' in manifest '${manifest.id}' cannot use value_separator='='."
                    )
                }
                if (parameter.position != null) {
                    throw CommandBuildException.InvalidManifestException(
                        "Parameter '${parameter.id}' in manifest '${manifest.id}' cannot combine value_separator='=' with position."
                    )
                }
            }
        }

        for (parameter in manifest.parameters) {
            if (parameter.requiredUnless.isNotEmpty()) {
                if (parameter.required) {
                    throw CommandBuildException.InvalidManifestException(
                        "Parameter '${parameter.id}' in manifest '${manifest.id}' cannot specify both required=true and required_unless."
                    )
                }
                for (refId in parameter.requiredUnless) {
                    if (refId == parameter.id) {
                        throw CommandBuildException.InvalidManifestException(
                            "Parameter '${parameter.id}' in manifest '${manifest.id}' cannot reference itself in required_unless."
                        )
                    }
                    if (refId !in parametersById) {
                        throw CommandBuildException.InvalidManifestException(
                            "Parameter '${parameter.id}' in manifest '${manifest.id}' references unknown parameter '$refId' in required_unless."
                        )
                    }
                }
            }
            if (parameter.requiresParams.isNotEmpty()) {
                for (reqId in parameter.requiresParams) {
                    if (reqId == parameter.id) {
                        throw CommandBuildException.InvalidManifestException(
                            "Parameter '${parameter.id}' in manifest '${manifest.id}' cannot reference itself in requires_params."
                        )
                    }
                    if (reqId !in parametersById) {
                        throw CommandBuildException.InvalidManifestException(
                            "Parameter '${parameter.id}' in manifest '${manifest.id}' references unknown parameter '$reqId' in requires_params."
                        )
                    }
                    if (reqId in parameter.conflictsWith) {
                        throw CommandBuildException.InvalidManifestException(
                            "Parameter '${parameter.id}' in manifest '${manifest.id}' cannot both require and conflict with '$reqId'."
                        )
                    }
                }
            }
        }

        for (providedKey in values.keys) {
            if (providedKey !in parametersById) {
                throw CommandBuildException.UnknownParameterException(providedKey)
            }
        }

        val activeValues = LinkedHashMap<String, Any>()
        for (parameter in manifest.parameters) {
            if (parameter.id in suppressedParameterIds) continue
            val rawValue = values[parameter.id] ?: continue
            if (rawValue is JsonNull) continue

            when (parameter.type) {
                ParameterType.TOGGLE -> {
                    val enabled = extractBoolean(parameter.id, rawValue)
                    if (enabled) {
                        activeValues[parameter.id] = true
                    }
                }

                ParameterType.TEXT, ParameterType.SELECT -> {
                    val text = extractString(parameter.id, rawValue)
                    val inferredFormat = InputValidator.inferFormat(parameter)
                    val allowAmpersand = parameter.type == ParameterType.TEXT &&
                        (inferredFormat == InputFormat.URL || inferredFormat == InputFormat.HYDRA_FORM)
                    if (InputValidator.containsForbiddenCharacters(text, allowAmpersand = allowAmpersand)) {
                        throw CommandBuildException.InvalidInputException(
                            parameter.id,
                            "Input contains forbidden shell metacharacters or control characters."
                        )
                    }
                    if (text.isNotBlank()) {
                        activeValues[parameter.id] = text
                    }
                }

                ParameterType.NUMBER -> {
                    val numberText = extractNumberAsString(parameter.id, rawValue)
                    if (InputValidator.containsForbiddenCharacters(numberText)) {
                        throw CommandBuildException.InvalidInputException(
                            parameter.id,
                            "Input contains forbidden shell metacharacters or control characters."
                        )
                    }
                    if (numberText.isNotBlank()) {
                        activeValues[parameter.id] = numberText
                    }
                }
            }
        }

        // 1. Enforce required and conditionally required parameters.
        for (parameter in manifest.parameters) {
            val conditionallyRequired = parameter.requiredUnless.isNotEmpty() &&
                parameter.requiredUnless.none { it in activeValues }
            if ((parameter.required || conditionallyRequired) && parameter.id !in activeValues) {
                if (conditionallyRequired) {
                    val exemptLabels = parameter.requiredUnless
                        .mapNotNull { parametersById[it]?.label }
                        .joinToString(" or ")
                    throw CommandBuildException.MissingRequiredParameterException(
                        parameterId = parameter.id,
                        customMessage = "${parameter.label} is required unless $exemptLabels is enabled.",
                    )
                }
                throw CommandBuildException.MissingRequiredParameterException(parameter.id)
            }
        }

        // 2. Enforce root privilege restrictions.
        for (parameter in manifest.parameters) {
            if (parameter.id in activeValues && parameter.requiresRoot && executionMode != ExecutionMode.ROOT) {
                throw CommandBuildException.RootRequiredException(parameter.id, parameter.label)
            }
        }

        // 3. Enforce conflicts_with in both directions.
        for (parameter in manifest.parameters) {
            if (parameter.id !in activeValues) continue
            for (conflictId in parameter.conflictsWith) {
                if (conflictId in activeValues) {
                    throw CommandBuildException.ConflictingParametersException(parameter.id, conflictId)
                }
            }
        }

        // 3b. Enforce active parameter dependencies (requires_params).
        for (parameter in manifest.parameters) {
            if (parameter.id !in activeValues || parameter.requiresParams.isEmpty()) continue
            for (reqId in parameter.requiresParams) {
                if (reqId !in activeValues) {
                    val reqLabel = parametersById[reqId]?.label ?: reqId
                    throw CommandBuildException.MissingRequiredParameterException(
                        parameterId = reqId,
                        customMessage = "'${parameter.label}' requires '$reqLabel' to be provided.",
                    )
                }
            }
        }

        // 4. Validate each active parameter and assemble flags before positional arguments.
        val flagArgs = mutableListOf<String>()
        val positionalArgs = mutableListOf<IndexedPositionalArg>()
        val validatedValues = HashMap<String, String>()
        val activeToggleIds = HashSet<String>()

        for ((index, parameter) in manifest.parameters.withIndex()) {
            val activeValue = activeValues[parameter.id] ?: continue
            val flag = parameter.flag
            if (flag != null) {
                validateFlag(parameter.id, flag)
            }

            when (parameter.type) {
                ParameterType.TOGGLE -> {
                    activeToggleIds.add(parameter.id)
                    if (flag == null) {
                        if (manifest.id == "socat" && parameter.id in SocatCommandPolicy.POLICY_MANAGED_TOGGLE_IDS) {
                            continue
                        }
                        throw CommandBuildException.InvalidManifestException(
                            "Toggle parameter '${parameter.id}' must declare a non-null flag."
                        )
                    }
                    flagArgs.add(flag)
                }

                ParameterType.SELECT -> {
                    val selected = activeValue as String
                    if (parameter.options.isEmpty() || selected !in parameter.options) {
                        throw CommandBuildException.InvalidInputException(
                            parameter.id,
                            "Value '$selected' is not in allowed options ${parameter.options}."
                        )
                    }
                    if (InputValidator.containsForbiddenCharacters(selected)) {
                        throw CommandBuildException.InvalidInputException(
                            parameter.id,
                            "Selected option contains forbidden characters."
                        )
                    }
                    validatedValues[parameter.id] = selected
                    when {
                        flag != null -> appendFlagValue(flagArgs, flag, selected, parameter.valueSeparator)
                        parameter.position == null && selected.startsWith("-") -> flagArgs.add(selected)
                        else -> positionalArgs.add(
                            IndexedPositionalArg(
                                position = parameter.position ?: Int.MAX_VALUE,
                                declarationIndex = index,
                                value = selected,
                            )
                        )
                    }
                }

                ParameterType.TEXT, ParameterType.NUMBER -> {
                    val rawText = activeValue as String
                    if (manifest.id == "redis-cli" && parameter.id == "command") {
                        val tokens = try {
                            RedisClientPolicy.tokenizeCommand(rawText)
                        } catch (e: IllegalArgumentException) {
                            throw CommandBuildException.InvalidInputException(
                                parameter.id,
                                e.message ?: "Invalid Redis command.",
                            )
                        }
                        validatedValues[parameter.id] = tokens.joinToString(" ")
                        for (token in tokens) {
                            positionalArgs.add(
                                IndexedPositionalArg(
                                    position = parameter.position ?: Int.MAX_VALUE,
                                    declarationIndex = index,
                                    value = token,
                                )
                            )
                        }
                        continue
                    }

                    if (manifest.id == "nuclei" && parameter.id == "template_path") {
                        val validatedTemplate = NucleiCommandPolicy.validateTemplatePath(rawText)
                        validatedValues[parameter.id] = validatedTemplate
                        if (flag != null) {
                            appendFlagValue(flagArgs, flag, validatedTemplate, parameter.valueSeparator)
                        }
                        continue
                    }

                    val format = InputValidator.inferFormat(parameter)
                    val validated = when (val result = InputValidator.validate(rawText, format, allowLeadingDash = false)) {
                        is ValidationResult.Valid -> result.value
                        is ValidationResult.Invalid -> throw CommandBuildException.InvalidInputException(
                            parameter.id,
                            result.reason
                        )
                    }
                    validatedValues[parameter.id] = validated
                    if (flag != null) {
                        appendFlagValue(flagArgs, flag, validated, parameter.valueSeparator)
                    } else {
                        positionalArgs.add(
                            IndexedPositionalArg(
                                position = parameter.position ?: Int.MAX_VALUE,
                                declarationIndex = index,
                                value = validated,
                            )
                        )
                    }
                }
            }
        }

        // Tool-specific semantic invariant: socat uses strictly structured network-only address specs.
        if (manifest.id == "socat") {
            return SocatCommandPolicy.buildArgv(
                validatedValues = validatedValues,
                activeToggles = activeToggleIds,
            )
        }

        // Tool-specific semantic invariant: penelope enforces strict port, interface & safe flag allowlist.
        if (manifest.id == "penelope") {
            return PenelopeCommandPolicy.buildArgv(
                validatedValues = validatedValues,
                activeToggles = activeToggleIds,
            )
        }

        // Tool-specific semantic invariant: nuclei enforces offline -duc -nc -jsonl, template confinement & bounded limits.
        if (manifest.id == "nuclei") {
            return NucleiCommandPolicy.assembleValidatedArgv(
                validatedValues = validatedValues,
                templatesInstalled = true,
            )
        }

        // Tool-specific semantic invariant: ffuf requires FUZZ in either Target URL or Custom HTTP Header.
        if (manifest.id == "ffuf") {
            val urlValue = validatedValues["url"].orEmpty()
            val headerValue = validatedValues["custom_header"].orEmpty()
            if (!urlValue.contains("FUZZ") && !headerValue.contains("FUZZ")) {
                throw CommandBuildException.InvalidInputException(
                    parameterId = "url",
                    reason = "ffuf requires the FUZZ placeholder in either Target URL or Custom HTTP Header (e.g., Host: FUZZ.example.com).",
                )
            }
        }

        val orderedPositionalArgs = positionalArgs
            .sortedWith(compareBy<IndexedPositionalArg>({ it.position }, { it.declarationIndex }))
            .map { it.value }

        return buildList(1 + flagArgs.size + orderedPositionalArgs.size) {
            add(binary)
            addAll(flagArgs)
            addAll(orderedPositionalArgs)
        }
    }

    private fun appendFlagValue(
        flagArgs: MutableList<String>,
        flag: String,
        value: String,
        separator: ValueSeparator,
    ) {
        when (separator) {
            ValueSeparator.SPACE -> {
                flagArgs.add(flag)
                flagArgs.add(value)
            }
            ValueSeparator.EQUALS -> {
                flagArgs.add("$flag=$value")
            }
        }
    }

    private data class IndexedPositionalArg(
        val position: Int,
        val declarationIndex: Int,
        val value: String,
    )

    /**
     * Evaluates [InteractiveExecutionPolicy] for [manifest] and builds the validated argv vector
     * with any policy-suppressed parameters (such as `radare2`'s `-q`) cleanly excluded.
     */
    fun buildForInteractiveMode(
        manifest: ToolManifest,
        values: Map<String, Any?>,
        executionMode: ExecutionMode,
        interactiveToggleEnabled: Boolean,
    ): List<String> {
        val decision = InteractiveExecutionPolicy.evaluate(
            manifest = manifest,
            formValues = values,
            interactiveToggleEnabled = interactiveToggleEnabled,
        )
        return build(
            manifest = manifest,
            values = values,
            executionMode = executionMode,
            suppressedParameterIds = decision.suppressedParameterIds,
        )
    }

    /**
     * Convenience helper for building a command from a [ToolPreset] plus user [overrides]
     * (such as a required `target` value).
     */
    fun buildFromPreset(
        manifest: ToolManifest,
        preset: ToolPreset,
        overrides: Map<String, Any?> = emptyMap(),
        executionMode: ExecutionMode,
        suppressedParameterIds: Set<String> = emptySet(),
    ): List<String> {
        val merged = LinkedHashMap<String, Any?>(preset.values.size + overrides.size)
        merged.putAll(preset.values)
        merged.putAll(overrides)
        return build(manifest, merged, executionMode, suppressedParameterIds)
    }

    private fun validateBinary(binary: String) {
        if (!BINARY_REGEX.matches(binary) || binary == "." || binary == "..") {
            throw CommandBuildException.InvalidManifestException(
                "Invalid binary name '$binary': must match ^[a-zA-Z0-9._-]+$."
            )
        }
    }

    private fun validateFlag(parameterId: String, flag: String) {
        if (!FLAG_REGEX.matches(flag)) {
            throw CommandBuildException.InvalidManifestException(
                "Invalid flag '$flag' on parameter '$parameterId'."
            )
        }
    }

    private fun extractBoolean(parameterId: String, rawValue: Any): Boolean = when (rawValue) {
        is Boolean -> rawValue
        is JsonPrimitive -> {
            val parsed = rawValue.booleanOrNull
            parsed ?: throw CommandBuildException.InvalidInputException(
                parameterId,
                "Expected boolean value for toggle parameter."
            )
        }
        is String -> when (rawValue) {
            "true" -> true
            "false" -> false
            else -> throw CommandBuildException.InvalidInputException(
                parameterId,
                "Expected boolean value for toggle parameter."
            )
        }
        else -> throw CommandBuildException.InvalidInputException(
            parameterId,
            "Expected boolean value for toggle parameter."
        )
    }

    private fun extractString(parameterId: String, rawValue: Any): String = when (rawValue) {
        is String -> rawValue
        is JsonPrimitive -> rawValue.content
        else -> throw CommandBuildException.InvalidInputException(
            parameterId,
            "Expected string value."
        )
    }

    private fun extractNumberAsString(parameterId: String, rawValue: Any): String = when (rawValue) {
        is Int, is Long -> rawValue.toString()
        is String -> rawValue
        is JsonPrimitive -> rawValue.content
        else -> throw CommandBuildException.InvalidInputException(
            parameterId,
            "Expected integer value."
        )
    }
}
