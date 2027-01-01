package com.aucorp.pocketsec.core.explorer

import com.aucorp.pocketsec.core.execution.LogLine
import com.aucorp.pocketsec.core.execution.StreamType
import com.aucorp.pocketsec.domain.model.InputFormat
import com.aucorp.pocketsec.domain.validator.InputValidator
import com.aucorp.pocketsec.domain.validator.ValidationResult
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.Closeable
import java.io.File
import java.io.IOException
import java.io.OutputStream
import java.nio.file.Files
import java.nio.file.LinkOption
import java.util.UUID

/**
 * Strict validator preventing `smbclient -c` command injection (including `!` local shell escape,
 * `;`, `"`, `\`, `` ` ``, `$`, `/`, path traversal `..`, leading `-`, and control characters).
 */
object SmbPathValidator {

    const val MAX_NAME_LENGTH: Int = 255

    private val FORBIDDEN_CHARS: Set<Char> = setOf(
        '!',
        ';',
        '"',
        '\'',
        '\\',
        '`',
        '$',
        '*',
        '?',
        '/',
        '\r',
        '\n',
        '\u0000',
    )

    fun unsafeReasonForShare(name: String): String? = unsafeReasonForToken(name, "Share name")

    fun unsafeReasonForSegment(segment: String): String? = unsafeReasonForToken(segment, "Path name")

    fun isSafeShareName(name: String): Boolean = unsafeReasonForShare(name) == null

    fun isSafePathSegment(segment: String): Boolean = unsafeReasonForSegment(segment) == null

    fun isSafeDeletableEntry(entry: RemoteFileEntry): Boolean =
        entry.name != "." && entry.name != ".." && isSafePathSegment(entry.name)

    fun validateShareName(name: String): String {
        val reason = unsafeReasonForShare(name)
        if (reason != null) {
            throw IllegalArgumentException(reason)
        }
        return name
    }

    fun validatePathSegment(segment: String): String {
        val reason = unsafeReasonForSegment(segment)
        if (reason != null) {
            throw IllegalArgumentException(reason)
        }
        return segment
    }

    private fun unsafeReasonForToken(token: String, label: String): String? {
        if (token.isBlank()) return "$label must not be blank."
        val trimmed = token.trim()
        if (token == "." || token == ".." || trimmed == "." || trimmed == "..") {
            return "$label must not be '.' or '..'."
        }
        if (token.trimStart().startsWith("-")) return "$label must not start with '-'."
        for (ch in token) {
            if (ch in FORBIDDEN_CHARS || ch.code < 0x20 || ch.code == 0x7F || ch.isISOControl()) {
                return "$label contains disallowed character for smbclient."
            }
        }
        if (token.length > MAX_NAME_LENGTH || token.toByteArray(Charsets.UTF_8).size > MAX_NAME_LENGTH) {
            return "$label exceeds $MAX_NAME_LENGTH bytes."
        }
        return null
    }
}

/**
 * Confined, symlink-safe temporary download target under `<rootfs>/tmp/pocketsec-smb-dl-<uuid>.tmp`
 * enforcing [RemoteFileExplorerCaps.MAX_DOWNLOAD_BYTES] (25 MiB) and guaranteed cleanup.
 */
class SmbDownloadSidecar private constructor(
    val hostFile: File,
    val guestFilePath: String,
) : Closeable {

    fun isWithinSizeLimit(maxBytes: Long = RemoteFileExplorerCaps.MAX_DOWNLOAD_BYTES): Boolean {
        val path = hostFile.toPath()
        if (!Files.exists(path, LinkOption.NOFOLLOW_LINKS) || Files.isSymbolicLink(path)) {
            return false
        }
        return hostFile.length() <= maxBytes
    }

    /**
     * Streams the downloaded regular file into [outputStream] while strictly enforcing [maxBytes].
     * Returns the exact byte count copied, or throws [IOException] if missing, symlinked, or oversized.
     */
    @Throws(IOException::class)
    fun copyBoundedToOutputStream(
        outputStream: OutputStream,
        maxBytes: Long = RemoteFileExplorerCaps.MAX_DOWNLOAD_BYTES,
    ): Long {
        val path = hostFile.toPath()
        if (Files.isSymbolicLink(path) || !Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS)) {
            throw IOException("Downloaded SMB file is missing or not a regular file.")
        }
        if (hostFile.length() > maxBytes) {
            throw IOException(
                "Downloaded file exceeds maximum safe limit (${maxBytes / (1024L * 1024L)} MiB)."
            )
        }
        val buffer = ByteArray(16_384)
        var total = 0L
        hostFile.inputStream().use { input ->
            while (true) {
                val read = input.read(buffer)
                if (read < 0) break
                if (read > 0) {
                    total += read
                    if (total > maxBytes) {
                        throw IOException(
                            "Downloaded file exceeds maximum safe limit (${maxBytes / (1024L * 1024L)} MiB)."
                        )
                    }
                    outputStream.write(buffer, 0, read)
                }
            }
            outputStream.flush()
        }
        return total
    }

    fun cleanup() {
        ConfinedTmpSidecarHelper.deleteFileSafely(hostFile)
    }

    override fun close() {
        cleanup()
    }

    companion object {
        private const val GUEST_TMP_DIR: String = "/tmp"
        private const val FILE_PREFIX: String = "pocketsec-smb-dl-"
        private const val FILE_SUFFIX: String = ".tmp"

        private val VALID_GUEST_TEMP_PATH_REGEX =
            Regex("""^/tmp/pocketsec-smb-dl-[a-fA-F0-9-]+\.tmp$""")

        internal fun isValidGuestTempPath(path: String): Boolean =
            VALID_GUEST_TEMP_PATH_REGEX.matches(path)

        fun prepare(rootfsDir: File): SmbDownloadSidecar {
            val tmpDir = ConfinedTmpSidecarHelper.prepareTmpDir(rootfsDir, "SMB download sidecar")
            val fileName = "$FILE_PREFIX${UUID.randomUUID()}$FILE_SUFFIX"
            val hostFile = File(tmpDir, fileName)
            val guestPath = "$GUEST_TMP_DIR/$fileName"
            ConfinedTmpSidecarHelper.deleteFileSafely(hostFile)
            return SmbDownloadSidecar(
                hostFile = hostFile,
                guestFilePath = guestPath,
            )
        }
    }
}

/**
 * Builds injection-safe `smbclient` argv vectors for share enumeration, read-only directory browsing,
 * bounded file downloads, and interactive share sessions (zero `sh -c`, zero CLI password leaks).
 */
object SmbClientActionBuilder {

    fun buildListSharesCommand(
        host: String,
        port: Int? = null,
        noPass: Boolean = false,
        user: String? = null,
        authSidecar: SmbAuthFileSidecar? = null,
    ): List<String> {
        val safeHost = validateHost(host)
        val args = ArrayList<String>(8)
        args.add("smbclient")
        args.add("-L")
        args.add("//$safeHost")
        appendPortIfPresent(args, port)
        appendAuthFlags(args, noPass = noPass, user = user, authSidecar = authSidecar, defaultNoPass = true)
        return args.toList()
    }

    fun buildListDirectoryCommand(
        host: String,
        share: String,
        pathSegments: List<String> = emptyList(),
        port: Int? = null,
        noPass: Boolean = false,
        user: String? = null,
        authSidecar: SmbAuthFileSidecar? = null,
    ): List<String> {
        val safeHost = validateHost(host)
        val safeShare = SmbPathValidator.validateShareName(share)
        val safeSegments = pathSegments.map { SmbPathValidator.validatePathSegment(it) }

        val smbCmd = if (safeSegments.isEmpty()) {
            "ls"
        } else {
            val dirPath = safeSegments.joinToString("/")
            "cd \"$dirPath\"; ls"
        }

        val args = ArrayList<String>(10)
        args.add("smbclient")
        args.add("//$safeHost/$safeShare")
        appendPortIfPresent(args, port)
        appendAuthFlags(args, noPass = noPass, user = user, authSidecar = authSidecar, defaultNoPass = true)
        args.add("-c")
        args.add(smbCmd)
        return args.toList()
    }

    fun buildDownloadCommand(
        host: String,
        share: String,
        pathSegments: List<String> = emptyList(),
        fileName: String,
        guestTempDestPath: String,
        port: Int? = null,
        noPass: Boolean = false,
        user: String? = null,
        authSidecar: SmbAuthFileSidecar? = null,
    ): List<String> {
        val safeHost = validateHost(host)
        val safeShare = SmbPathValidator.validateShareName(share)
        val safeSegments = pathSegments.map { SmbPathValidator.validatePathSegment(it) }
        val safeFile = SmbPathValidator.validatePathSegment(fileName)
        require(SmbDownloadSidecar.isValidGuestTempPath(guestTempDestPath)) {
            "Download destination path must be a confined /tmp/pocketsec-smb-dl-<uuid>.tmp path."
        }

        val smbCmd = if (safeSegments.isEmpty()) {
            "get \"$safeFile\" \"$guestTempDestPath\""
        } else {
            val dirPath = safeSegments.joinToString("/")
            "cd \"$dirPath\"; get \"$safeFile\" \"$guestTempDestPath\""
        }

        val args = ArrayList<String>(10)
        args.add("smbclient")
        args.add("//$safeHost/$safeShare")
        appendPortIfPresent(args, port)
        appendAuthFlags(args, noPass = noPass, user = user, authSidecar = authSidecar, defaultNoPass = true)
        args.add("-c")
        args.add(smbCmd)
        return args.toList()
    }

    fun buildUploadCommand(
        host: String,
        share: String,
        pathSegments: List<String> = emptyList(),
        stagedGuestPath: String,
        remoteFileName: String,
        port: Int? = null,
        noPass: Boolean = false,
        user: String? = null,
        authSidecar: SmbAuthFileSidecar? = null,
    ): List<String> {
        val safeHost = validateHost(host)
        val safeShare = SmbPathValidator.validateShareName(share)
        val safeSegments = pathSegments.map { SmbPathValidator.validatePathSegment(it) }
        val safeFile = SmbPathValidator.validatePathSegment(remoteFileName)
        require(RemoteUploadSidecar.isValidGuestUploadPath(stagedGuestPath)) {
            "Upload source path must be a confined /tmp/pocketsec-upload-<uuid>.tmp path."
        }

        val smbCmd = if (safeSegments.isEmpty()) {
            "put \"$stagedGuestPath\" \"$safeFile\""
        } else {
            val dirPath = safeSegments.joinToString("/")
            "cd \"$dirPath\"; put \"$stagedGuestPath\" \"$safeFile\""
        }

        val args = ArrayList<String>(10)
        args.add("smbclient")
        args.add("//$safeHost/$safeShare")
        appendPortIfPresent(args, port)
        appendAuthFlags(args, noPass = noPass, user = user, authSidecar = authSidecar, defaultNoPass = true)
        args.add("-c")
        args.add(smbCmd)
        return args.toList()
    }

    fun buildDeleteCommand(
        host: String,
        share: String,
        pathSegments: List<String> = emptyList(),
        entryName: String,
        isDirectory: Boolean,
        port: Int? = null,
        noPass: Boolean = false,
        user: String? = null,
        authSidecar: SmbAuthFileSidecar? = null,
    ): List<String> {
        val safeHost = validateHost(host)
        val safeShare = SmbPathValidator.validateShareName(share)
        val safeSegments = pathSegments.map { SmbPathValidator.validatePathSegment(it) }
        val safeEntry = SmbPathValidator.validatePathSegment(entryName)

        val op = if (isDirectory) "rmdir" else "del"
        val smbCmd = if (safeSegments.isEmpty()) {
            "$op \"$safeEntry\""
        } else {
            val dirPath = safeSegments.joinToString("/")
            "cd \"$dirPath\"; $op \"$safeEntry\""
        }

        val args = ArrayList<String>(10)
        args.add("smbclient")
        args.add("//$safeHost/$safeShare")
        appendPortIfPresent(args, port)
        appendAuthFlags(args, noPass = noPass, user = user, authSidecar = authSidecar, defaultNoPass = true)
        args.add("-c")
        args.add(smbCmd)
        return args.toList()
    }

    fun buildCreateDirectoryCommand(
        host: String,
        share: String,
        pathSegments: List<String> = emptyList(),
        dirName: String,
        port: Int? = null,
        noPass: Boolean = false,
        user: String? = null,
        authSidecar: SmbAuthFileSidecar? = null,
    ): List<String> {
        val safeHost = validateHost(host)
        val safeShare = SmbPathValidator.validateShareName(share)
        val safeSegments = pathSegments.map { SmbPathValidator.validatePathSegment(it) }
        val validatedDir = RemoteDirectoryNameValidator.validate(dirName)
        val safeDir = SmbPathValidator.validatePathSegment(validatedDir)

        val smbCmd = if (safeSegments.isEmpty()) {
            "mkdir \"$safeDir\""
        } else {
            val dirPath = safeSegments.joinToString("/")
            "cd \"$dirPath\"; mkdir \"$safeDir\""
        }

        val args = ArrayList<String>(10)
        args.add("smbclient")
        args.add("//$safeHost/$safeShare")
        appendPortIfPresent(args, port)
        appendAuthFlags(args, noPass = noPass, user = user, authSidecar = authSidecar, defaultNoPass = true)
        args.add("-c")
        args.add(smbCmd)
        return args.toList()
    }

    fun buildInteractiveConnectCommand(
        host: String,
        share: String,
        port: Int? = null,
        noPass: Boolean = false,
        user: String? = null,
        authSidecar: SmbAuthFileSidecar? = null,
    ): List<String> {
        val safeHost = validateHost(host)
        val safeShare = SmbPathValidator.validateShareName(share)

        val args = ArrayList<String>(8)
        args.add("smbclient")
        args.add("//$safeHost/$safeShare")
        appendPortIfPresent(args, port)
        appendAuthFlags(args, noPass = noPass, user = user, authSidecar = authSidecar, defaultNoPass = false)
        return args.toList()
    }

    fun formatDisplayCommand(
        argv: List<String>,
        authSidecar: SmbAuthFileSidecar? = null,
    ): String {
        val secretPath = authSidecar?.guestFilePath
        return argv.joinToString(" ") { token ->
            if (secretPath != null && token == secretPath) {
                SmbAuthFileSidecar.REDACTED_AUTH_PATH
            } else {
                token
            }
        }
    }

    private fun validateHost(host: String): String {
        val trimmed = host.trim()
        require(!trimmed.contains('/')) { "SMB host must not contain CIDR or path slashes." }
        return when (val result = InputValidator.validate(trimmed, InputFormat.IP_OR_HOST, allowLeadingDash = false)) {
            is ValidationResult.Valid -> result.value
            is ValidationResult.Invalid -> throw IllegalArgumentException("Invalid SMB host: ${result.reason}")
        }
    }

    private fun appendPortIfPresent(args: MutableList<String>, port: Int?) {
        if (port == null) return
        require(port in 1..65535) { "SMB port must be in 1..65535 (got $port)." }
        args.add("-p")
        args.add(port.toString())
    }

    private fun appendAuthFlags(
        args: MutableList<String>,
        noPass: Boolean,
        user: String?,
        authSidecar: SmbAuthFileSidecar?,
        defaultNoPass: Boolean,
    ) {
        when {
            authSidecar != null -> {
                args.add("-A")
                args.add(authSidecar.guestFilePath)
            }

            noPass -> {
                args.add("-N")
            }

            !user.isNullOrBlank() -> {
                val trimmedUser = user.trim()
                require(!trimmedUser.contains('%')) {
                    "SMB username must not embed '%' password syntax; use the auth file sidecar."
                }
                val validatedUser = when (
                    val res = InputValidator.validate(trimmedUser, InputFormat.GENERIC, allowLeadingDash = false)
                ) {
                    is ValidationResult.Valid -> res.value
                    is ValidationResult.Invalid -> throw IllegalArgumentException("Invalid SMB username: ${res.reason}")
                }
                args.add("-U")
                args.add(validatedUser)
            }

            defaultNoPass -> {
                args.add("-N")
            }
        }
    }
}

/**
 * Bounded directory listing result produced by [SmbClientParser.parseDirectoryListing].
 */
data class SmbDirectoryListingResult(
    val entries: List<RemoteFileEntry>,
    val truncated: Boolean,
)

/**
 * Parses `smbclient -L` share lists and `smbclient -c ls` directory listings into
 * tool-agnostic [RemoteShareEntry] / [RemoteFileEntry] models.
 */
object SmbClientParser {

    private val SPECIAL_SHARES: Set<String> = setOf("IPC$", "PRINT$", "ADMIN$")
    private val SHARE_ROW_REGEX = Regex(
        """^\s*(\S.*?)\s+(Disk|IPC|Printer|Communication)\s*(.*)$""",
        RegexOption.IGNORE_CASE,
    )
    private val DIR_ENTRY_REGEX = Regex(
        """^\s+(.+?)\s+(?:([DAHSRNV]+)\s+)?(\d+)\s+((?:Mon|Tue|Wed|Thu|Fri|Sat|Sun)\s+[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+\d{4})\s*$"""
    )

    fun parseSharesFromLogLines(lines: List<LogLine>): List<RemoteShareEntry> =
        parseShares(lines.asSequence().filter { it.stream == StreamType.STDOUT }.map { it.text }.toList())

    suspend fun parseSharesFromLogLinesAsync(
        lines: List<LogLine>,
        dispatcher: CoroutineDispatcher = Dispatchers.Default,
    ): List<RemoteShareEntry> = withContext(dispatcher) {
        parseSharesFromLogLines(lines)
    }

    fun parseDirectoryListingFromLogLines(lines: List<LogLine>): SmbDirectoryListingResult =
        parseDirectoryListing(lines.asSequence().filter { it.stream == StreamType.STDOUT }.map { it.text }.toList())

    suspend fun parseDirectoryListingFromLogLinesAsync(
        lines: List<LogLine>,
        dispatcher: CoroutineDispatcher = Dispatchers.Default,
    ): SmbDirectoryListingResult = withContext(dispatcher) {
        parseDirectoryListingFromLogLines(lines)
    }

    fun parseShares(lines: List<String>): List<RemoteShareEntry> {
        if (lines.isEmpty()) return emptyList()

        val shares = ArrayList<RemoteShareEntry>()
        val seenNames = HashSet<String>()
        var inShareTable = false

        for (rawLine in lines) {
            val trimmed = rawLine.trim()
            if (!inShareTable) {
                if (trimmed.startsWith("Sharename", ignoreCase = true) && trimmed.contains("Type", ignoreCase = true)) {
                    inShareTable = true
                }
                continue
            }

            if (trimmed.isEmpty()) {
                if (shares.isNotEmpty()) break
                continue
            }
            if (trimmed.all { it == '-' || it == ' ' }) {
                continue
            }
            if (trimmed.startsWith("SMB1 disabled", ignoreCase = true) ||
                trimmed.startsWith("Reconnecting", ignoreCase = true) ||
                trimmed.startsWith("Server", ignoreCase = true) ||
                trimmed.startsWith("Workgroup", ignoreCase = true)
            ) {
                break
            }

            val match = SHARE_ROW_REGEX.matchEntire(rawLine) ?: continue
            val name = match.groupValues[1].trim()
            val type = match.groupValues[2].trim()
            val comment = match.groupValues[3].trim()
            if (name.isEmpty() || !seenNames.add(name)) continue
            if (shares.size >= RemoteFileExplorerCaps.MAX_SHARES) break

            val isSpecial = name.uppercase() in SPECIAL_SHARES || !type.equals("Disk", ignoreCase = true)
            val unsafeReason = SmbPathValidator.unsafeReasonForShare(name)
            shares.add(
                RemoteShareEntry(
                    name = name,
                    type = type,
                    comment = comment,
                    isSpecial = isSpecial,
                    isSafeName = unsafeReason == null,
                    unsafeReason = unsafeReason,
                )
            )
        }
        return shares.toList()
    }

    fun parseDirectoryListing(lines: List<String>): SmbDirectoryListingResult {
        if (lines.isEmpty()) {
            return SmbDirectoryListingResult(entries = emptyList(), truncated = false)
        }

        val entries = ArrayList<RemoteFileEntry>()
        var truncated = false

        for (rawLine in lines) {
            val match = DIR_ENTRY_REGEX.matchEntire(rawLine) ?: continue
            val name = match.groupValues[1].trimEnd()
            if (name == "." || name == ".." || name.isBlank()) continue

            if (entries.size >= RemoteFileExplorerCaps.MAX_ENTRIES) {
                truncated = true
                break
            }

            val attrs = match.groupValues[2]
            val sizeBytes = match.groupValues[3].toLongOrNull() ?: 0L
            val modified = match.groupValues[4].trim()
            val isDirectory = attrs.contains('D', ignoreCase = true)
            val unsafeReason = SmbPathValidator.unsafeReasonForSegment(name)

            entries.add(
                RemoteFileEntry(
                    name = name,
                    isDirectory = isDirectory,
                    sizeBytes = sizeBytes,
                    modified = modified,
                    isSafeName = unsafeReason == null,
                    unsafeReason = unsafeReason,
                )
            )
        }

        return SmbDirectoryListingResult(
            entries = entries.toList(),
            truncated = truncated,
        )
    }
}
