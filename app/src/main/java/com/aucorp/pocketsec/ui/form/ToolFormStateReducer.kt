package com.aucorp.pocketsec.ui.form

import com.aucorp.pocketsec.core.ExecutionMode
import com.aucorp.pocketsec.domain.CommandBuildException
import com.aucorp.pocketsec.domain.SafeCommandBuilder
import com.aucorp.pocketsec.domain.model.InputFormat
import com.aucorp.pocketsec.domain.model.ParameterType
import com.aucorp.pocketsec.domain.model.ResourceImpact
import com.aucorp.pocketsec.domain.model.ToolManifest
import com.aucorp.pocketsec.domain.model.ToolParameter
import com.aucorp.pocketsec.domain.model.ToolPreset
import kotlinx.serialization.json.booleanOrNull

/**
 * Live command preview state produced exclusively through [SafeCommandBuilder].
 */
sealed interface CommandPreview {
    data class Ready(
        val argv: List<String>,
        val displayCommand: String,
    ) : CommandPreview

    data class Invalid(
        val message: String,
    ) : CommandPreview
}

/**
 * Warning metadata shown when a high-impact parameter is active.
 */
data class HighImpactWarning(
    val parameterId: String,
    val baseWarning: String,
    val includeLowRamAdvisory: Boolean,
)

/**
 * One-shot UI effects emitted by [ToolFormStateReducer].
 */
sealed interface FormEffect {
    data class ShowRootRequiredSnackbar(
        val parameterLabel: String,
    ) : FormEffect
}

/**
 * Immutable state backing the dynamic tool execution form.
 */
data class ToolFormState(
    val manifest: ToolManifest,
    val values: Map<String, Any>,
    val executionMode: ExecutionMode,
    val isLowRamDevice: Boolean,
    val preview: CommandPreview,
    val activeHighImpactWarnings: Map<String, HighImpactWarning>,
    val showProotCompatDisabledNotice: Boolean = false,
    val disabledByConflict: Map<String, String> = emptyMap(),
    val lowPortRootWarnings: Set<String> = emptySet(),
    val missingRequiredParameters: Set<String> = emptySet(),
    val missingRequiredUnlessLabels: Map<String, String> = emptyMap(),
    val suppressedParameterIds: Set<String> = emptySet(),
)

/**
 * Result of reducing a single form event.
 */
data class ReductionResult(
    val state: ToolFormState,
    val effects: List<FormEffect> = emptyList(),
)

/**
 * Pure JVM-testable state reducer for declarative [ToolManifest] forms.
 *
 * All command previews are generated via [SafeCommandBuilder] so the live preview
 * and actual execution argument vector can never diverge.
 */
class ToolFormStateReducer(
    private val commandBuilder: SafeCommandBuilder = SafeCommandBuilder,
) {

    fun initialState(
        manifest: ToolManifest,
        executionMode: ExecutionMode,
        isLowRamDevice: Boolean,
    ): ToolFormState {
        val defaults = LinkedHashMap<String, Any>()
        for (parameter in manifest.parameters) {
            val defaultPrimitive = parameter.defaultValue
            val skipForRoot = parameter.requiresRoot && executionMode != ExecutionMode.ROOT
            when (parameter.type) {
                ParameterType.TOGGLE -> {
                    val enabled = if (!skipForRoot) defaultPrimitive?.booleanOrNull ?: false else false
                    defaults[parameter.id] = enabled
                }
                ParameterType.TEXT, ParameterType.SELECT, ParameterType.NUMBER -> {
                    if (!skipForRoot && defaultPrimitive != null && defaultPrimitive.content.isNotBlank()) {
                        defaults[parameter.id] = defaultPrimitive.content
                    }
                }
            }
        }
        return recomputeState(
            manifest = manifest,
            values = defaults,
            executionMode = executionMode,
            isLowRamDevice = isLowRamDevice,
        )
    }

    /**
     * Restores non-secret saved form values onto [initialState] while enforcing `requiresRoot`,
     * validating [ParameterType.SELECT] options, clearing bidirectional conflicts, and
     * recomputing live preview/warnings/missing required parameters.
     */
    fun restoreValues(
        manifest: ToolManifest,
        savedValues: Map<String, Any>,
        executionMode: ExecutionMode,
        isLowRamDevice: Boolean,
        suppressedParameterIds: Set<String> = emptySet(),
    ): ToolFormState {
        val base = initialState(
            manifest = manifest,
            executionMode = executionMode,
            isLowRamDevice = isLowRamDevice,
        )
        if (savedValues.isEmpty()) {
            return if (suppressedParameterIds.isEmpty()) {
                base
            } else {
                recomputeState(
                    manifest = manifest,
                    values = base.values,
                    executionMode = executionMode,
                    isLowRamDevice = isLowRamDevice,
                    suppressedParameterIds = suppressedParameterIds,
                )
            }
        }

        val updated = LinkedHashMap(base.values)
        for ((paramId, rawValue) in savedValues) {
            val parameter = manifest.findParameter(paramId) ?: continue
            val skipForRoot = parameter.requiresRoot && executionMode != ExecutionMode.ROOT
            when (parameter.type) {
                ParameterType.TOGGLE -> {
                    val enabled = rawValue as? Boolean ?: continue
                    if (enabled && skipForRoot) continue
                    updated[paramId] = enabled
                    if (enabled) {
                        clearConflicts(manifest, updated, paramId)
                    }
                }
                ParameterType.TEXT, ParameterType.NUMBER, ParameterType.SELECT -> {
                    val text = rawValue as? String ?: continue
                    if (text.isBlank()) {
                        updated.remove(paramId)
                    } else {
                        if (skipForRoot) continue
                        if (parameter.type == ParameterType.SELECT &&
                            parameter.options.isNotEmpty() &&
                            text !in parameter.options
                        ) {
                            continue
                        }
                        updated[paramId] = text
                        clearConflicts(manifest, updated, paramId)
                    }
                }
            }
        }

        return recomputeState(
            manifest = manifest,
            values = updated,
            executionMode = executionMode,
            isLowRamDevice = isLowRamDevice,
            suppressedParameterIds = suppressedParameterIds,
        )
    }

    fun onToggleChanged(
        state: ToolFormState,
        paramId: String,
        enabled: Boolean,
    ): ReductionResult {
        val parameter = state.manifest.findParameter(paramId) ?: return ReductionResult(state)
        if (parameter.type != ParameterType.TOGGLE) return ReductionResult(state)

        if (enabled && parameter.requiresRoot && state.executionMode != ExecutionMode.ROOT) {
            return ReductionResult(
                state = state,
                effects = listOf(FormEffect.ShowRootRequiredSnackbar(parameter.label)),
            )
        }

        val updated = LinkedHashMap(state.values)
        updated[paramId] = enabled
        if (enabled) {
            clearConflicts(state.manifest, updated, paramId)
        }

        return ReductionResult(
            state = recomputeState(
                manifest = state.manifest,
                values = updated,
                executionMode = state.executionMode,
                isLowRamDevice = state.isLowRamDevice,
                suppressedParameterIds = state.suppressedParameterIds,
            )
        )
    }

    fun onTextChanged(
        state: ToolFormState,
        paramId: String,
        text: String,
    ): ReductionResult {
        val parameter = state.manifest.findParameter(paramId) ?: return ReductionResult(state)
        if (parameter.type != ParameterType.TEXT && parameter.type != ParameterType.NUMBER) {
            return ReductionResult(state)
        }

        if (text.isNotBlank() && parameter.requiresRoot && state.executionMode != ExecutionMode.ROOT) {
            return ReductionResult(
                state = state,
                effects = listOf(FormEffect.ShowRootRequiredSnackbar(parameter.label)),
            )
        }

        val updated = LinkedHashMap(state.values)
        if (text.isBlank()) {
            updated.remove(paramId)
        } else {
            updated[paramId] = text
            clearConflicts(state.manifest, updated, paramId)
        }

        return ReductionResult(
            state = recomputeState(
                manifest = state.manifest,
                values = updated,
                executionMode = state.executionMode,
                isLowRamDevice = state.isLowRamDevice,
                suppressedParameterIds = state.suppressedParameterIds,
            )
        )
    }

    fun onSelectChanged(
        state: ToolFormState,
        paramId: String,
        option: String?,
    ): ReductionResult {
        val parameter = state.manifest.findParameter(paramId) ?: return ReductionResult(state)
        if (parameter.type != ParameterType.SELECT) return ReductionResult(state)

        if (!option.isNullOrBlank() && parameter.requiresRoot && state.executionMode != ExecutionMode.ROOT) {
            return ReductionResult(
                state = state,
                effects = listOf(FormEffect.ShowRootRequiredSnackbar(parameter.label)),
            )
        }

        val updated = LinkedHashMap(state.values)
        if (option.isNullOrBlank()) {
            updated.remove(paramId)
        } else {
            updated[paramId] = option
            clearConflicts(state.manifest, updated, paramId)
        }

        return ReductionResult(
            state = recomputeState(
                manifest = state.manifest,
                values = updated,
                executionMode = state.executionMode,
                isLowRamDevice = state.isLowRamDevice,
                suppressedParameterIds = state.suppressedParameterIds,
            )
        )
    }

    fun onApplyPreset(
        state: ToolFormState,
        preset: ToolPreset,
    ): ReductionResult {
        val updated = LinkedHashMap<String, Any>()
        val effects = mutableListOf<FormEffect>()
        val blockedRootParamIds = LinkedHashSet<String>()

        // Step A: Reset all toggles to false and leave non-preserved options absent,
        // matching SafeCommandBuilder.buildFromPreset so manifest defaults never leak
        // into presets that intentionally omit them (e.g., nmap deep_root_scan omits -Pn).
        for (parameter in state.manifest.parameters) {
            if (parameter.type == ParameterType.TOGGLE) {
                updated[parameter.id] = false
            }
        }

        // Step B: Preserve non-blank primary target / input values omitted from preset.values.
        for (parameter in state.manifest.parameters) {
            val skipForRoot = parameter.requiresRoot && state.executionMode != ExecutionMode.ROOT
            if (skipForRoot || parameter.id in preset.values) continue
            if (isPreservablePrimaryInput(parameter)) {
                val existing = state.values[parameter.id] as? String
                if (!existing.isNullOrBlank()) {
                    updated[parameter.id] = existing
                    clearConflicts(state.manifest, updated, parameter.id)
                }
            }
        }

        for ((paramId, primitive) in preset.values) {
            val parameter = state.manifest.findParameter(paramId) ?: continue
            val isActivating = when (parameter.type) {
                ParameterType.TOGGLE -> primitive.booleanOrNull == true
                ParameterType.TEXT, ParameterType.SELECT, ParameterType.NUMBER -> primitive.content.isNotBlank()
            }

            if (isActivating && parameter.requiresRoot && state.executionMode != ExecutionMode.ROOT) {
                blockedRootParamIds.add(paramId)
                effects.add(FormEffect.ShowRootRequiredSnackbar(parameter.label))
                continue
            }

            when (parameter.type) {
                ParameterType.TOGGLE -> {
                    val enabled = primitive.booleanOrNull ?: continue
                    updated[paramId] = enabled
                    if (enabled) {
                        clearConflicts(state.manifest, updated, paramId)
                    }
                }
                ParameterType.TEXT, ParameterType.SELECT, ParameterType.NUMBER -> {
                    val content = primitive.content
                    if (content.isBlank()) {
                        updated.remove(paramId)
                    } else {
                        updated[paramId] = content
                        clearConflicts(state.manifest, updated, paramId)
                    }
                }
            }
        }

        // If a preset tried to disable proot compatibility mode by enabling root-only
        // conflicting parameters that were blocked in PROOT, keep compatibility mode ON.
        if (state.executionMode != ExecutionMode.ROOT && blockedRootParamIds.isNotEmpty()) {
            val unprivParam = state.manifest.findParameter(UNPRIVILEGED_MODE_PARAM_ID)
            if (unprivParam?.type == ParameterType.TOGGLE && unprivParam.defaultValue?.booleanOrNull == true) {
                val unprivConflicts = findBidirectionalConflicts(state.manifest, UNPRIVILEGED_MODE_PARAM_ID)
                if (blockedRootParamIds.any { it in unprivConflicts }) {
                    updated[UNPRIVILEGED_MODE_PARAM_ID] = true
                }
            }
        }

        return ReductionResult(
            state = recomputeState(
                manifest = state.manifest,
                values = updated,
                executionMode = state.executionMode,
                isLowRamDevice = state.isLowRamDevice,
                suppressedParameterIds = state.suppressedParameterIds,
            ),
            effects = effects,
        )
    }

    fun onSuppressedParametersChanged(
        state: ToolFormState,
        suppressedParameterIds: Set<String>,
    ): ReductionResult {
        if (suppressedParameterIds == state.suppressedParameterIds) return ReductionResult(state)
        return ReductionResult(
            state = recomputeState(
                manifest = state.manifest,
                values = state.values,
                executionMode = state.executionMode,
                isLowRamDevice = state.isLowRamDevice,
                suppressedParameterIds = suppressedParameterIds,
            )
        )
    }

    /**
     * Applies cross-tool handoff [prefillValues] safely onto [state], coercing `"true"`/`"false"`
     * strings for [ParameterType.TOGGLE] fields, keeping valid text/number/select strings,
     * ignoring unknown parameter IDs, and recomputing preview/warnings/validation metadata.
     */
    fun applyPrefillValues(
        state: ToolFormState,
        prefillValues: Map<String, String>,
    ): ReductionResult {
        if (prefillValues.isEmpty()) return ReductionResult(state)
        val updated = LinkedHashMap(state.values)
        val effects = mutableListOf<FormEffect>()

        for ((paramId, rawValue) in prefillValues) {
            val parameter = state.manifest.findParameter(paramId) ?: continue
            when (parameter.type) {
                ParameterType.TOGGLE -> {
                    val parsedBool = when (rawValue.trim().lowercase()) {
                        "true" -> true
                        "false" -> false
                        else -> continue
                    }
                    if (parsedBool && parameter.requiresRoot && state.executionMode != ExecutionMode.ROOT) {
                        effects.add(FormEffect.ShowRootRequiredSnackbar(parameter.label))
                        continue
                    }
                    updated[paramId] = parsedBool
                    if (parsedBool) {
                        clearConflicts(state.manifest, updated, paramId)
                    }
                }
                ParameterType.TEXT, ParameterType.NUMBER, ParameterType.SELECT -> {
                    if (rawValue.isBlank()) {
                        updated.remove(paramId)
                    } else {
                        if (parameter.requiresRoot && state.executionMode != ExecutionMode.ROOT) {
                            effects.add(FormEffect.ShowRootRequiredSnackbar(parameter.label))
                            continue
                        }
                        if (parameter.type == ParameterType.SELECT &&
                            parameter.options.isNotEmpty() &&
                            rawValue !in parameter.options
                        ) {
                            continue
                        }
                        updated[paramId] = rawValue
                        clearConflicts(state.manifest, updated, paramId)
                    }
                }
            }
        }

        return ReductionResult(
            state = recomputeState(
                manifest = state.manifest,
                values = updated,
                executionMode = state.executionMode,
                isLowRamDevice = state.isLowRamDevice,
                suppressedParameterIds = state.suppressedParameterIds,
            ),
            effects = effects,
        )
    }

    fun onExecutionModeChanged(
        state: ToolFormState,
        newMode: ExecutionMode,
    ): ReductionResult {
        if (newMode == state.executionMode) return ReductionResult(state)

        val updated = LinkedHashMap(state.values)
        if (newMode != ExecutionMode.ROOT) {
            for (parameter in state.manifest.parameters) {
                if (parameter.requiresRoot) {
                    clearParameter(updated, parameter)
                }
            }
            val unprivParam = state.manifest.findParameter(UNPRIVILEGED_MODE_PARAM_ID)
            if (unprivParam?.type == ParameterType.TOGGLE && unprivParam.defaultValue?.booleanOrNull == true) {
                updated[UNPRIVILEGED_MODE_PARAM_ID] = true
            }
        }

        return ReductionResult(
            state = recomputeState(
                manifest = state.manifest,
                values = updated,
                executionMode = newMode,
                isLowRamDevice = state.isLowRamDevice,
                suppressedParameterIds = state.suppressedParameterIds,
            )
        )
    }

    private fun recomputeState(
        manifest: ToolManifest,
        values: Map<String, Any>,
        executionMode: ExecutionMode,
        isLowRamDevice: Boolean,
        suppressedParameterIds: Set<String> = emptySet(),
    ): ToolFormState {
        val preview = try {
            val argv = commandBuilder.build(
                manifest = manifest,
                values = values,
                executionMode = executionMode,
                suppressedParameterIds = suppressedParameterIds,
            )
            CommandPreview.Ready(
                argv = argv,
                displayCommand = formatDisplayCommand(argv),
            )
        } catch (exception: CommandBuildException) {
            CommandPreview.Invalid(
                message = exception.message ?: "Invalid command configuration.",
            )
        }

        val warnings = LinkedHashMap<String, HighImpactWarning>()
        for (parameter in manifest.parameters) {
            if (parameter.id in suppressedParameterIds) continue
            if (parameter.resourceImpact != ResourceImpact.HIGH) continue
            if (isParameterActive(parameter, values[parameter.id])) {
                warnings[parameter.id] = HighImpactWarning(
                    parameterId = parameter.id,
                    baseWarning = parameter.warningText ?: DEFAULT_HIGH_IMPACT_WARNING,
                    includeLowRamAdvisory = isLowRamDevice,
                )
            }
        }

        val disabledByConflict = LinkedHashMap<String, String>()
        val lowPortRootWarnings = LinkedHashSet<String>()
        val missingRequiredParameters = LinkedHashSet<String>()
        val missingRequiredUnlessLabels = LinkedHashMap<String, String>()
        for (parameter in manifest.parameters) {
            if (parameter.id in suppressedParameterIds) continue
            if (parameter.type != ParameterType.TOGGLE) {
                val conflictingIds = findBidirectionalConflicts(manifest, parameter.id)
                val activeBlocker = conflictingIds
                    .filterNot { it in suppressedParameterIds }
                    .mapNotNull { conflictId -> manifest.findParameter(conflictId) }
                    .firstOrNull { candidate -> isParameterActive(candidate, values[candidate.id]) }
                if (activeBlocker != null) {
                    disabledByConflict[parameter.id] = activeBlocker.label
                }
            }
            if (executionMode != ExecutionMode.ROOT &&
                parameter.type == ParameterType.NUMBER &&
                parameter.id == SOURCE_PORT_PARAM_ID
            ) {
                val raw = (values[parameter.id] as? String)?.trim()
                val port = raw?.toIntOrNull()
                if (port != null && port < 1024) {
                    lowPortRootWarnings.add(parameter.id)
                }
            }
            val isActive = isParameterActive(parameter, values[parameter.id])
            if (!isActive) {
                if (parameter.required) {
                    missingRequiredParameters.add(parameter.id)
                } else if (parameter.requiredUnless.isNotEmpty()) {
                    val exemptParams = parameter.requiredUnless
                        .filterNot { it in suppressedParameterIds }
                        .mapNotNull { exemptId -> manifest.findParameter(exemptId) }
                    val isExempt = exemptParams.any { exempt ->
                        isParameterActive(exempt, values[exempt.id])
                    }
                    if (!isExempt) {
                        missingRequiredParameters.add(parameter.id)
                        val exemptLabels = exemptParams.joinToString(separator = " or ") { it.label }
                        if (exemptLabels.isNotBlank()) {
                            missingRequiredUnlessLabels[parameter.id] = exemptLabels
                        }
                    }
                }
            }
        }

        val unprivParam = manifest.findParameter(UNPRIVILEGED_MODE_PARAM_ID)
        val showProotCompatDisabledNotice = executionMode == ExecutionMode.PROOT &&
            unprivParam?.type == ParameterType.TOGGLE &&
            unprivParam.defaultValue?.booleanOrNull == true &&
            values[UNPRIVILEGED_MODE_PARAM_ID] as? Boolean == false

        return ToolFormState(
            manifest = manifest,
            values = values.toMap(),
            executionMode = executionMode,
            isLowRamDevice = isLowRamDevice,
            preview = preview,
            activeHighImpactWarnings = warnings,
            showProotCompatDisabledNotice = showProotCompatDisabledNotice,
            disabledByConflict = disabledByConflict,
            lowPortRootWarnings = lowPortRootWarnings,
            missingRequiredParameters = missingRequiredParameters,
            missingRequiredUnlessLabels = missingRequiredUnlessLabels,
            suppressedParameterIds = suppressedParameterIds,
        )
    }

    private fun clearConflicts(
        manifest: ToolManifest,
        values: MutableMap<String, Any>,
        activatedParamId: String,
    ) {
        val conflictingIds = findBidirectionalConflicts(manifest, activatedParamId)
        for (conflictId in conflictingIds) {
            val conflictingParam = manifest.findParameter(conflictId) ?: continue
            clearParameter(values, conflictingParam)
        }
    }

    private fun findBidirectionalConflicts(
        manifest: ToolManifest,
        paramId: String,
    ): Set<String> {
        val conflicts = LinkedHashSet<String>()
        val targetParam = manifest.findParameter(paramId)
        if (targetParam != null) {
            conflicts.addAll(targetParam.conflictsWith)
        }
        for (other in manifest.parameters) {
            if (other.id != paramId && paramId in other.conflictsWith) {
                conflicts.add(other.id)
            }
        }
        return conflicts
    }

    private fun clearParameter(
        values: MutableMap<String, Any>,
        parameter: ToolParameter,
    ) {
        if (parameter.type == ParameterType.TOGGLE) {
            values[parameter.id] = false
        } else {
            values.remove(parameter.id)
        }
    }

    private fun isPreservablePrimaryInput(parameter: ToolParameter): Boolean {
        if (parameter.type != ParameterType.TEXT && parameter.type != ParameterType.NUMBER) {
            return false
        }
        return parameter.required ||
            parameter.requiredUnless.isNotEmpty() ||
            parameter.filePicker != null ||
            parameter.inputFormat in PRESERVABLE_INPUT_FORMATS
    }

    private fun isParameterActive(
        parameter: ToolParameter,
        value: Any?,
    ): Boolean = when (parameter.type) {
        ParameterType.TOGGLE -> value as? Boolean == true
        ParameterType.TEXT, ParameterType.SELECT, ParameterType.NUMBER ->
            (value as? String)?.isNotBlank() == true
    }

    private fun ToolManifest.findParameter(paramId: String): ToolParameter? =
        parameters.firstOrNull { it.id == paramId }

    private fun formatDisplayCommand(argv: List<String>): String =
        argv.joinToString(separator = " ") { token ->
            if (SAFE_SHELL_TOKEN_REGEX.matches(token)) {
                token
            } else {
                "'${token.replace("'", "'\\''")}'"
            }
        }

    companion object {
        const val UNPRIVILEGED_MODE_PARAM_ID: String = "unprivileged_mode"
        const val SOURCE_PORT_PARAM_ID: String = "source_port"
        private val PRESERVABLE_INPUT_FORMATS = setOf(
            InputFormat.URL,
            InputFormat.FILE_PATH,
            InputFormat.WORDLIST_PATH,
        )
        private val SAFE_SHELL_TOKEN_REGEX = Regex("^[a-zA-Z0-9._/:@+=-]+$")
        const val DEFAULT_HIGH_IMPACT_WARNING: String =
            "This option may increase battery, CPU, memory, or network usage."
    }
}
