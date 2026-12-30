package com.aucorp.pocketsec.domain.model

import com.aucorp.pocketsec.domain.ModuleCategory
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.JsonPrimitive

@Serializable
enum class ParameterType {
    @SerialName("text")
    TEXT,

    @SerialName("toggle")
    TOGGLE,

    @SerialName("select")
    SELECT,

    @SerialName("number")
    NUMBER,
}

@Serializable
enum class InputFormat {
    @SerialName("ip_or_host")
    IP_OR_HOST,

    @SerialName("host_or_host_port")
    HOST_OR_HOST_PORT,

    @SerialName("port_range")
    PORT_RANGE,

    @SerialName("url")
    URL,

    @SerialName("file_path")
    FILE_PATH,

    @SerialName("wordlist_path")
    WORDLIST_PATH,

    @SerialName("network_interface")
    NETWORK_INTERFACE,

    @SerialName("http_header")
    HTTP_HEADER,

    @SerialName("mac_address")
    MAC_ADDRESS,

    @SerialName("hydra_form")
    HYDRA_FORM,

    @SerialName("cve_id")
    CVE_ID,

    @SerialName("integer")
    INTEGER,

    @SerialName("generic")
    GENERIC,
}

@Serializable
enum class ResourceImpact {
    @SerialName("normal")
    NORMAL,

    @SerialName("high")
    HIGH,
}

@Serializable
enum class InstallSource {
    @SerialName("alpine_apk")
    ALPINE_APK,

    @SerialName("static_binary")
    STATIC_BINARY,

    @SerialName("python_pip")
    PYTHON_PIP,

    @SerialName("python_dataset")
    PYTHON_DATASET,

    @SerialName("wordlist_pack")
    WORDLIST_PACK,
}

@Serializable
enum class ArchiveFormat {
    @SerialName("raw")
    RAW,

    @SerialName("tar.gz")
    TAR_GZ,

    @SerialName("zip")
    ZIP,
}

/**
 * Downloadable artifact specification for `static_binary` and `wordlist_pack` modules.
 */
@Serializable
data class ArtifactSpec(
    val url: String,
    val sha256: String,
    @SerialName("archive_format")
    val archiveFormat: ArchiveFormat = ArchiveFormat.RAW,
    @SerialName("entry_path")
    val entryPath: String? = null,
    @SerialName("license_entry_path")
    val licenseEntryPath: String? = null,
)

/**
 * ABI-keyed artifact descriptors for modules that fetch prebuilt binaries, datasets, or wordlists.
 */
@Serializable
data class ModuleArtifacts(
    @SerialName("arm64-v8a")
    val arm64V8a: ArtifactSpec? = null,
    @SerialName("armeabi-v7a")
    val armeabiV7a: ArtifactSpec? = null,
    @SerialName("noarch")
    val noarch: ArtifactSpec? = null,
    @SerialName("license")
    val license: ArtifactSpec? = null,
) {
    /**
     * Resolves the artifact matching [abi], falling back to [noarch] when available.
     */
    fun forAbi(abi: String): ArtifactSpec? = when (abi) {
        "arm64-v8a" -> arm64V8a ?: noarch
        "armeabi-v7a" -> armeabiV7a ?: noarch
        else -> noarch
    }
}

@Serializable
enum class FilePickerMode {
    @SerialName("ephemeral")
    EPHEMERAL,

    @SerialName("persistent_wordlist")
    PERSISTENT_WORDLIST,
}

/**
 * Declarative Android SAF file-picker configuration attached to a file or wordlist parameter.
 */
@Serializable
data class FilePickerSpec(
    val mode: FilePickerMode,
    @SerialName("mime_types")
    val mimeTypes: List<String>,
)

/**
 * Separator used between a CLI flag and its value when emitting argument vectors.
 */
@Serializable
enum class ValueSeparator {
    @SerialName(" ")
    SPACE,

    @SerialName("=")
    EQUALS,
}

/**
 * Declarative definition of a single CLI parameter rendered in the dynamic form UI
 * and validated by `SafeCommandBuilder`.
 */
@Serializable
data class ToolParameter(
    val id: String,
    val label: String,
    val flag: String? = null,
    @SerialName("value_separator")
    val valueSeparator: ValueSeparator = ValueSeparator.SPACE,
    val position: Int? = null,
    val type: ParameterType,
    @SerialName("input_format")
    val inputFormat: InputFormat? = null,
    @SerialName("file_picker")
    val filePicker: FilePickerSpec? = null,
    @SerialName("default_value")
    val defaultValue: JsonPrimitive? = null,
    val required: Boolean = false,
    @SerialName("required_unless")
    val requiredUnless: List<String> = emptyList(),
    val placeholder: String? = null,
    val options: List<String> = emptyList(),
    @SerialName("requires_root")
    val requiresRoot: Boolean = false,
    @SerialName("resource_impact")
    val resourceImpact: ResourceImpact = ResourceImpact.NORMAL,
    @SerialName("warning_text")
    val warningText: String? = null,
    @SerialName("requires_params")
    val requiresParams: List<String> = emptyList(),
    @SerialName("conflicts_with")
    val conflictsWith: List<String> = emptyList(),
    val description: String? = null,
)

@Serializable
enum class OutputTipLevel {
    @SerialName("info")
    INFO,

    @SerialName("highlight")
    HIGHLIGHT,

    @SerialName("warning")
    WARNING,
}

/**
 * Beginner-friendly guidance entry explaining key output tokens produced by a tool.
 */
@Serializable
data class OutputTip(
    val token: String,
    val meaning: String,
    val level: OutputTipLevel = OutputTipLevel.INFO,
)

/**
 * Preconfigured parameter bundle used by the Quick Guide "Load into Form" flow.
 */
@Serializable
data class ToolPreset(
    val id: String,
    val title: String,
    val description: String? = null,
    val values: Map<String, JsonPrimitive> = emptyMap(),
)

/**
 * Distribution model describing how a module's binaries or assets reach the device.
 */
@Serializable
enum class LegalDistribution {
    @SerialName("runtime_download")
    RUNTIME_DOWNLOAD,
}

/**
 * Upstream license and attribution metadata attached to every catalog module.
 */
@Serializable
data class ModuleLegal(
    @SerialName("license_spdx")
    val licenseSpdx: String,
    @SerialName("upstream_url")
    val upstreamUrl: String,
    @SerialName("license_url")
    val licenseUrl: String,
    val distribution: LegalDistribution,
    val attribution: String? = null,
    @SerialName("license_notes")
    val licenseNotes: String? = null,
)

/**
 * Distinguishes executable CLI tools from non-executable data/resource packs (such as wordlists).
 */
@Serializable
enum class ModuleType {
    @SerialName("tool")
    TOOL,

    @SerialName("resource")
    RESOURCE,
}

/**
 * Execution style for an executable tool module.
 *
 * [STANDARD] runs non-interactively via pipes with streaming output.
 * [INTERACTIVE] always launches inside a real POSIX PTY session supporting live user input and prompts.
 * [HYBRID] defaults to standard streaming mode while offering an opt-in Interactive Terminal Mode toggle.
 */
@Serializable
enum class ToolExecutionMode {
    @SerialName("standard")
    STANDARD,

    @SerialName("interactive")
    INTERACTIVE,

    @SerialName("hybrid")
    HYBRID,
}

/**
 * Optional structured GUI explorer mode supported by an executable tool.
 */
@Serializable
enum class ExplorerMode {
    @SerialName("none")
    NONE,

    @SerialName("cards")
    CARDS,

    @SerialName("ports")
    PORTS,

    @SerialName("guided_db")
    GUIDED_DB,

    @SerialName("db_explorer")
    DB_EXPLORER,

    @SerialName("file_explorer")
    FILE_EXPLORER,

    @SerialName("binary_json")
    BINARY_JSON,

    @SerialName("nuclei_jsonl")
    NUCLEI_JSONL,
}

/**
 * Declarative quick command chip displayed in the collapsible Quick bar of
 * `InteractiveToolSessionScreen` for interactive and hybrid tools.
 *
 * When [autoSend] is `true`, tapping the chip sends [command] immediately; when `false`,
 * [command] is populated into the input field as an editable template (preserving trailing spaces).
 */
@Serializable
data class InteractiveQuickCommand(
    val label: String,
    val command: String,
    @SerialName("auto_send")
    val autoSend: Boolean,
)

/**
 * Full declarative module manifest matching `schemas/module.schema.json`.
 */
@Serializable
data class ToolManifest(
    val id: String,
    val name: String,
    @SerialName("module_type")
    val moduleType: ModuleType = ModuleType.TOOL,
    @SerialName("execution_mode")
    val executionMode: ToolExecutionMode = ToolExecutionMode.STANDARD,
    @SerialName("explorer_mode")
    val explorerMode: ExplorerMode = ExplorerMode.NONE,
    val description: String? = null,
    val category: ModuleCategory,
    val binary: String? = null,
    @SerialName("install_source")
    val installSource: InstallSource,
    val packages: List<String> = emptyList(),
    val dependencies: List<String> = emptyList(),
    val artifacts: ModuleArtifacts? = null,
    @SerialName("estimated_size_mb")
    val estimatedSizeMb: Double,
    @SerialName("requires_root_any")
    val requiresRootAny: Boolean = false,
    @SerialName("resource_impact")
    val resourceImpact: ResourceImpact? = null,
    @SerialName("resource_target_dir")
    val resourceTargetDir: String? = null,
    @SerialName("guide_path")
    val guidePath: String,
    val legal: ModuleLegal,
    val parameters: List<ToolParameter>,
    val presets: List<ToolPreset> = emptyList(),
    @SerialName("output_tips")
    val outputTips: List<OutputTip> = emptyList(),
    @SerialName("interactive_quick_commands")
    val interactiveQuickCommands: List<InteractiveQuickCommand> = emptyList(),
) {
    /**
     * True when the module supports interactive PTY sessions or a structured GUI explorer.
     */
    val isInteractiveCapable: Boolean
        get() = executionMode != ToolExecutionMode.STANDARD || explorerMode != ExplorerMode.NONE

    /**
     * True when the module supports opt-in Interactive Terminal Mode toggling alongside standard mode.
     */
    val isHybridInteractive: Boolean
        get() = executionMode == ToolExecutionMode.HYBRID

    init {
        require(!(moduleType == ModuleType.RESOURCE && executionMode != ToolExecutionMode.STANDARD)) {
            "Resource module '$id' must use standard execution_mode (got '$executionMode')."
        }
        require(!(moduleType == ModuleType.RESOURCE && explorerMode != ExplorerMode.NONE)) {
            "Resource module '$id' must use explorer_mode 'none' (got '$explorerMode')."
        }
        require(!(moduleType == ModuleType.RESOURCE && interactiveQuickCommands.isNotEmpty())) {
            "Resource module '$id' cannot declare interactive_quick_commands."
        }
        if (resourceTargetDir != null) {
            require(moduleType == ModuleType.RESOURCE) {
                "Tool module '$id' cannot declare resource_target_dir (only permitted on resource modules)."
            }
            require(resourceTargetDir in ALLOWED_RESOURCE_TARGET_DIRS) {
                "Resource module '$id' has unsupported resource_target_dir '$resourceTargetDir'."
            }
        }
    }

    companion object {
        val ALLOWED_RESOURCE_TARGET_DIRS: Set<String> = setOf(
            "usr/share/nuclei-templates",
        )
    }
}
