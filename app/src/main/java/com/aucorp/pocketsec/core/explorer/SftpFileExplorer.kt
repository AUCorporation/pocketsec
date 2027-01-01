package com.aucorp.pocketsec.core.explorer

import com.aucorp.pocketsec.core.execution.LogLine
import com.aucorp.pocketsec.core.execution.StreamType
import com.aucorp.pocketsec.core.execution.ToolExecutionGuard
import com.aucorp.pocketsec.domain.model.InputFormat
import com.aucorp.pocketsec.domain.model.ToolManifest
import com.aucorp.pocketsec.domain.validator.InputValidator
import com.aucorp.pocketsec.domain.validator.ValidationResult
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.contentOrNull
import java.io.Closeable
import java.io.File
import java.io.IOException
import java.io.OutputStream
import java.nio.file.Files
import java.nio.file.LinkOption
import java.util.Locale
import java.util.UUID

/**
 * Strict validator preventing OpenSSH `sftp -b` batch command injection and `remote_glob()`
 * expansion (including `!` local shell escape, `;`, `"`, `'`, `\`, `` ` ``, `$`, `*`, `?`,
 * `[`, `]`, `/`, `..`, leading `-`, and control characters).
 */
object SftpPathValidator {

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
        '[',
        ']',
        '/',
        '\r',
        '\n',
        '\u0000',
    )

    fun unsafeReasonForSegment(segment: String): String? {
        if (segment.isBlank()) return "Path segment must not be blank."
        if (segment.length > MAX_NAME_LENGTH) return "Path segment exceeds $MAX_NAME_LENGTH characters."
        if (segment == "." || segment == "..") return "Path segment must not be '.' or '..'."
        if (segment.trimStart().startsWith("-")) return "Path segment must not start with '-'."
        for (ch in segment) {
            if (ch in FORBIDDEN_CHARS || ch.isISOControl()) {
                return "Path segment contains disallowed character for sftp."
            }
        }
        return null
    }

    fun isSafePathSegment(segment: String): Boolean = unsafeReasonForSegment(segment) == null

    fun isSafeDeletableEntry(entry: RemoteFileEntry): Boolean =
        entry.name != "." && entry.name != ".." && isSafePathSegment(entry.name)

    fun validatePathSegment(segment: String): String {
        val reason = unsafeReasonForSegment(segment)
        if (reason != null) {
            throw IllegalArgumentException(reason)
        }
        return segment
    }

    fun buildSafeRemotePath(segments: List<String>): String {
        require(segments.isNotEmpty()) { "Remote SFTP path must contain at least one segment." }
        return segments.joinToString("/") { validatePathSegment(it) }
    }
}

/**
 * Confined, symlink-safe temporary download target under `<rootfs>/tmp/pocketsec-sftp-dl-<uuid>.tmp`
 * enforcing [RemoteFileExplorerCaps.MAX_DOWNLOAD_BYTES] (25 MiB) and guaranteed cleanup.
 */
class SftpDownloadSidecar private constructor(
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

    @Throws(IOException::class)
    fun copyBoundedToOutputStream(
        outputStream: OutputStream,
        maxBytes: Long = RemoteFileExplorerCaps.MAX_DOWNLOAD_BYTES,
    ): Long {
        val path = hostFile.toPath()
        if (Files.isSymbolicLink(path) || !Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS)) {
            throw IOException("Downloaded SFTP file is missing or not a regular file.")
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
        private const val FILE_PREFIX: String = "pocketsec-sftp-dl-"
        private const val FILE_SUFFIX: String = ".tmp"

        private val VALID_GUEST_TEMP_PATH_REGEX =
            Regex("""^/tmp/pocketsec-sftp-dl-[a-fA-F0-9-]+\.tmp$""")

        internal fun isValidGuestTempPath(path: String): Boolean =
            VALID_GUEST_TEMP_PATH_REGEX.matches(path)

        fun prepare(rootfsDir: File): SftpDownloadSidecar {
            val tmpDir = ConfinedTmpSidecarHelper.prepareTmpDir(rootfsDir, "SFTP download sidecar")
            val fileName = "$FILE_PREFIX${UUID.randomUUID()}$FILE_SUFFIX"
            val hostFile = File(tmpDir, fileName)
            val guestPath = "$GUEST_TMP_DIR/$fileName"
            ConfinedTmpSidecarHelper.deleteFileSafely(hostFile)
            return SftpDownloadSidecar(
                hostFile = hostFile,
                guestFilePath = guestPath,
            )
        }
    }
}

/**
 * Builds injection-safe OpenSSH `sftp -b` batch files and argv vectors for read-only directory
 * browsing and bounded file downloads (zero `sh -c`; uses `BatchMode=yes` when no password is
 * supplied and explicit `-o BatchMode=no` before `-b` when paired with `SSH_ASKPASS_REQUIRE=force`).
 */
object SftpActionBuilder {

    fun buildListDirectoryBatchLines(currentPath: List<String> = emptyList()): List<String> {
        return if (currentPath.isEmpty()) {
            listOf("ls -la")
        } else {
            val safePath = SftpPathValidator.buildSafeRemotePath(currentPath)
            listOf("cd \"$safePath\"", "ls -la")
        }
    }

    fun buildListDirectoryBatch(currentPath: List<String> = emptyList()): String =
        buildListDirectoryBatchLines(currentPath).joinToString(separator = "\n", postfix = "\n")

    fun buildDownloadBatchLines(
        currentPath: List<String> = emptyList(),
        fileName: String,
        guestDestPath: String,
    ): List<String> {
        val safeFile = SftpPathValidator.validatePathSegment(fileName)
        require(SftpDownloadSidecar.isValidGuestTempPath(guestDestPath)) {
            "Download destination path must be a confined /tmp/pocketsec-sftp-dl-<uuid>.tmp path."
        }
        val remotePath = if (currentPath.isEmpty()) {
            safeFile
        } else {
            "${SftpPathValidator.buildSafeRemotePath(currentPath)}/$safeFile"
        }
        return listOf("get \"$remotePath\" \"$guestDestPath\"")
    }

    fun buildDownloadBatch(
        currentPath: List<String> = emptyList(),
        fileName: String,
        guestDestPath: String,
    ): String = buildDownloadBatchLines(currentPath, fileName, guestDestPath)
        .joinToString(separator = "\n", postfix = "\n")

    fun buildUploadBatchLines(
        currentPath: List<String> = emptyList(),
        stagedGuestPath: String,
        remoteFileName: String,
    ): List<String> {
        require(RemoteUploadSidecar.isValidGuestUploadPath(stagedGuestPath)) {
            "Upload source path must be a confined /tmp/pocketsec-upload-<uuid>.tmp path."
        }
        val safeFile = SftpPathValidator.validatePathSegment(remoteFileName)
        val remotePath = if (currentPath.isEmpty()) {
            safeFile
        } else {
            "${SftpPathValidator.buildSafeRemotePath(currentPath)}/$safeFile"
        }
        return listOf("put \"$stagedGuestPath\" \"$remotePath\"")
    }

    fun buildUploadBatch(
        currentPath: List<String> = emptyList(),
        stagedGuestPath: String,
        remoteFileName: String,
    ): String = buildUploadBatchLines(currentPath, stagedGuestPath, remoteFileName)
        .joinToString(separator = "\n", postfix = "\n")

    fun buildDeleteBatchLines(
        currentPath: List<String> = emptyList(),
        entryName: String,
        isDirectory: Boolean,
    ): List<String> {
        val safeEntry = SftpPathValidator.validatePathSegment(entryName)
        val remotePath = if (currentPath.isEmpty()) {
            safeEntry
        } else {
            "${SftpPathValidator.buildSafeRemotePath(currentPath)}/$safeEntry"
        }
        require(remotePath.isNotBlank() && remotePath != "/" && remotePath != "." && remotePath != "..") {
            "Refusing to delete unsafe remote SFTP path."
        }
        val op = if (isDirectory) "rmdir" else "rm"
        return listOf("$op \"$remotePath\"")
    }

    fun buildDeleteBatch(
        currentPath: List<String> = emptyList(),
        entryName: String,
        isDirectory: Boolean,
    ): String = buildDeleteBatchLines(currentPath, entryName, isDirectory)
        .joinToString(separator = "\n", postfix = "\n")

    fun buildCreateDirectoryBatchLines(
        currentPath: List<String> = emptyList(),
        dirName: String,
    ): List<String> {
        val validatedDir = RemoteDirectoryNameValidator.validate(dirName)
        val safeDir = SftpPathValidator.validatePathSegment(validatedDir)
        val remotePath = if (currentPath.isEmpty()) {
            safeDir
        } else {
            "${SftpPathValidator.buildSafeRemotePath(currentPath)}/$safeDir"
        }
        return listOf("mkdir \"$remotePath\"")
    }

    fun buildCreateDirectoryBatch(
        currentPath: List<String> = emptyList(),
        dirName: String,
    ): String = buildCreateDirectoryBatchLines(currentPath, dirName)
        .joinToString(separator = "\n", postfix = "\n")

    fun buildListDirectoryCommand(
        manifest: ToolManifest,
        baseValues: Map<String, Any?>,
        batchSidecar: SftpBatchFileSidecar,
        isInstalled: (String) -> Boolean = { true },
        useAskpass: Boolean = false,
    ): List<String> = buildBatchCommand(
        manifest = manifest,
        baseValues = baseValues,
        batchSidecar = batchSidecar,
        isInstalled = isInstalled,
        useAskpass = useAskpass,
    )

    fun buildDownloadCommand(
        manifest: ToolManifest,
        baseValues: Map<String, Any?>,
        batchSidecar: SftpBatchFileSidecar,
        isInstalled: (String) -> Boolean = { true },
        useAskpass: Boolean = false,
    ): List<String> = buildBatchCommand(
        manifest = manifest,
        baseValues = baseValues,
        batchSidecar = batchSidecar,
        isInstalled = isInstalled,
        useAskpass = useAskpass,
    )

    fun buildUploadCommand(
        manifest: ToolManifest,
        baseValues: Map<String, Any?>,
        batchSidecar: SftpBatchFileSidecar,
        isInstalled: (String) -> Boolean = { true },
        useAskpass: Boolean = false,
    ): List<String> = buildBatchCommand(
        manifest = manifest,
        baseValues = baseValues,
        batchSidecar = batchSidecar,
        isInstalled = isInstalled,
        useAskpass = useAskpass,
    )

    fun buildDeleteCommand(
        manifest: ToolManifest,
        baseValues: Map<String, Any?>,
        batchSidecar: SftpBatchFileSidecar,
        isInstalled: (String) -> Boolean = { true },
        useAskpass: Boolean = false,
    ): List<String> = buildBatchCommand(
        manifest = manifest,
        baseValues = baseValues,
        batchSidecar = batchSidecar,
        isInstalled = isInstalled,
        useAskpass = useAskpass,
    )

    fun buildCreateDirectoryCommand(
        manifest: ToolManifest,
        baseValues: Map<String, Any?>,
        batchSidecar: SftpBatchFileSidecar,
        isInstalled: (String) -> Boolean = { true },
        useAskpass: Boolean = false,
    ): List<String> = buildBatchCommand(
        manifest = manifest,
        baseValues = baseValues,
        batchSidecar = batchSidecar,
        isInstalled = isInstalled,
        useAskpass = useAskpass,
    )

    fun buildBatchCommand(
        manifest: ToolManifest,
        baseValues: Map<String, Any?>,
        batchSidecar: SftpBatchFileSidecar,
        isInstalled: (String) -> Boolean = { true },
        useAskpass: Boolean = false,
    ): List<String> {
        ToolExecutionGuard.requireInstalled(manifest, isInstalled)
        require(manifest.id == "sftp") {
            "SftpActionBuilder only supports the 'sftp' manifest (got '${manifest.id}')."
        }

        val safeHost = validateHost(extractString(baseValues["host"]).orEmpty())
        val port = extractPort(baseValues["port"])
        val user = extractString(baseValues["user"])?.trim()?.takeIf { it.isNotEmpty() }
            ?.let(::validateUsername)
        val identityFile = extractString(baseValues["identity_file"])?.trim()?.takeIf { it.isNotEmpty() }
            ?.let(::validateIdentityFile)
        val compression = extractBoolean(baseValues["compression"])
        val verbose = extractBoolean(baseValues["verbose"])

        val args = ArrayList<String>(18)
        args.add("sftp")
        if (useAskpass) {
            // OpenSSH `sftp -b` implicitly enables BatchMode=yes when parsing `-b`, which suppresses
            // SSH_ASKPASS even under SSH_ASKPASS_REQUIRE=force. Because ssh_config is first-match-wins,
            // `-o BatchMode=no` MUST precede `-b`.
            args.add("-o")
            args.add("BatchMode=no")
            args.add("-o")
            args.add("StrictHostKeyChecking=accept-new")
            args.add("-o")
            args.add("NumberOfPasswordPrompts=1")
            args.add("-o")
            args.add("ConnectTimeout=10")
        } else {
            args.add("-o")
            args.add("BatchMode=yes")
            args.add("-o")
            args.add("StrictHostKeyChecking=accept-new")
            args.add("-o")
            args.add("ConnectTimeout=15")
        }
        args.add("-b")
        args.add(batchSidecar.guestFilePath)
        if (port != null) {
            args.add("-P")
            args.add(port.toString())
        }
        if (identityFile != null) {
            args.add("-i")
            args.add(identityFile)
        }
        if (user != null) {
            args.add("-oUser=$user")
        }
        if (compression) {
            args.add("-C")
        }
        if (verbose) {
            args.add("-v")
        }
        args.add(if (safeHost.contains(':')) "[$safeHost]" else safeHost)
        return args.toList()
    }

    fun buildDisplayCommand(
        argv: List<String>,
        batchSidecar: SftpBatchFileSidecar? = null,
        hasAskpass: Boolean = false,
    ): String {
        val secretBatchPath = batchSidecar?.guestFilePath
        val rendered = argv.joinToString(" ") { token ->
            if (secretBatchPath != null && token == secretBatchPath) {
                SftpBatchFileSidecar.REDACTED_BATCH_PATH
            } else {
                token
            }
        }
        return if (hasAskpass) SftpAskpassSidecar.formatPreview(rendered) else rendered
    }

    private fun validateHost(host: String): String {
        val trimmed = host.trim()
        require(trimmed.isNotEmpty()) { "SFTP host is required." }
        require(!trimmed.contains('/')) { "SFTP host must not contain CIDR or path slashes." }
        return when (val res = InputValidator.validate(trimmed, InputFormat.IP_OR_HOST, allowLeadingDash = false)) {
            is ValidationResult.Valid -> res.value
            is ValidationResult.Invalid -> throw IllegalArgumentException("Invalid SFTP host: ${res.reason}")
        }
    }

    private fun validateUsername(user: String): String {
        require(!user.any(Char::isWhitespace)) { "SFTP username must not contain whitespace." }
        return when (val res = InputValidator.validate(user, InputFormat.GENERIC, allowLeadingDash = false)) {
            is ValidationResult.Valid -> res.value
            is ValidationResult.Invalid -> throw IllegalArgumentException("Invalid SFTP username: ${res.reason}")
        }
    }

    private fun validateIdentityFile(path: String): String {
        return when (val res = InputValidator.validate(path, InputFormat.FILE_PATH, allowLeadingDash = false)) {
            is ValidationResult.Valid -> res.value
            is ValidationResult.Invalid -> throw IllegalArgumentException("Invalid SFTP identity file: ${res.reason}")
        }
    }

    private fun extractPort(raw: Any?): Int? {
        val text = extractString(raw)?.trim().orEmpty()
        if (text.isEmpty()) return null
        val parsed = text.toIntOrNull()
            ?: throw IllegalArgumentException("Invalid SFTP port '$text'.")
        require(parsed in 1..65535) { "SFTP port must be in 1..65535 (got $parsed)." }
        return parsed
    }

    private fun extractString(raw: Any?): String? = when (raw) {
        is String -> raw
        is Int, is Long -> raw.toString()
        is JsonPrimitive -> raw.contentOrNull
        else -> null
    }

    private fun extractBoolean(raw: Any?): Boolean = when (raw) {
        is Boolean -> raw
        is JsonPrimitive -> raw.booleanOrNull == true
        is String -> raw.equals("true", ignoreCase = true)
        else -> false
    }
}

/**
 * Bounded directory listing result produced by [SftpListParser].
 */
data class SftpListParseResult(
    val entries: List<RemoteFileEntry>,
    val truncated: Boolean,
    val authRequiresInteractiveHint: Boolean = false,
)

/**
 * Parses OpenSSH `sftp -b` (`ls -la` / `ls -ln`) POSIX long-listing lines into bounded,
 * tool-agnostic [RemoteFileEntry] models on [Dispatchers.Default].
 */
object SftpListParser {

    private val POSIX_LS_REGEX = Regex(
        """^([dlcbps-][rwxstST-]{9}[.+@]?)\s+(?:\d+|\?)\s+\S+\s+\S+\s+(\d+)\s+((?:[A-Z][a-z]{2}\s+\d{1,2}\s+(?:\d{2}:\d{2}|\d{4}))|(?:\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}(?::\d{2})?))\s+(.+)$"""
    )

    private val AUTH_INTERACTIVE_HINTS: List<String> = listOf(
        "permission denied (publickey",
        "permission denied (password",
        "permission denied (keyboard-interactive",
        "batchmode",
        "no more authentication methods",
        "host key verification failed",
    )

    fun parseLines(
        stdoutLines: List<String>,
        stderrLines: List<String> = emptyList(),
    ): SftpListParseResult {
        val authHint = detectAuthInteractiveHint(stdoutLines) || detectAuthInteractiveHint(stderrLines)
        if (stdoutLines.isEmpty()) {
            return SftpListParseResult(
                entries = emptyList(),
                truncated = false,
                authRequiresInteractiveHint = authHint,
            )
        }

        val entries = ArrayList<RemoteFileEntry>()
        var truncated = false

        for (rawLine in stdoutLines) {
            val cleaned = rawLine.trimEnd('\r', '\n').trimStart()
            if (cleaned.isEmpty() || cleaned.startsWith("sftp>") || cleaned.startsWith("total ")) {
                continue
            }

            val match = POSIX_LS_REGEX.matchEntire(cleaned) ?: continue
            val perms = match.groupValues[1]
            val sizeBytes = match.groupValues[2].toLongOrNull() ?: 0L
            val modified = match.groupValues[3].trim()
            val rawName = match.groupValues[4].trimEnd()

            val isSymlink = perms.startsWith('l')
            val isDirectory = perms.startsWith('d')
            val displayName = if (isSymlink) {
                rawName.substringBefore(" -> ").trimEnd()
            } else {
                rawName
            }

            if (displayName == "." || displayName == ".." || displayName.isBlank()) {
                continue
            }

            if (entries.size >= RemoteFileExplorerCaps.MAX_ENTRIES) {
                truncated = true
                break
            }

            val unsafeReason = if (isSymlink) {
                "Symbolic links cannot be browsed or downloaded in SFTP File Explorer; use Interactive Terminal Mode."
            } else {
                SftpPathValidator.unsafeReasonForSegment(displayName)
            }

            entries.add(
                RemoteFileEntry(
                    name = displayName,
                    isDirectory = isDirectory,
                    sizeBytes = sizeBytes,
                    modified = modified,
                    isSafeName = unsafeReason == null,
                    unsafeReason = unsafeReason,
                    isSymlink = isSymlink,
                )
            )
        }

        return SftpListParseResult(
            entries = entries.toList(),
            truncated = truncated,
            authRequiresInteractiveHint = authHint,
        )
    }

    fun parseLogLines(lines: List<LogLine>): SftpListParseResult {
        val stdout = lines.asSequence().filter { it.stream == StreamType.STDOUT }.map { it.text }.toList()
        val stderr = lines.asSequence().filter { it.stream == StreamType.STDERR }.map { it.text }.toList()
        return parseLines(stdoutLines = stdout, stderrLines = stderr)
    }

    suspend fun parseLogLinesAsync(
        lines: List<LogLine>,
        dispatcher: CoroutineDispatcher = Dispatchers.Default,
    ): SftpListParseResult = withContext(dispatcher) {
        parseLogLines(lines)
    }

    suspend fun parseLinesAsync(
        stdoutLines: List<String>,
        stderrLines: List<String> = emptyList(),
        dispatcher: CoroutineDispatcher = Dispatchers.Default,
    ): SftpListParseResult = withContext(dispatcher) {
        parseLines(stdoutLines = stdoutLines, stderrLines = stderrLines)
    }

    private fun detectAuthInteractiveHint(lines: List<String>): Boolean {
        for (line in lines) {
            val lower = line.lowercase(Locale.ROOT)
            if (AUTH_INTERACTIVE_HINTS.any { it in lower }) {
                return true
            }
        }
        return false
    }
}
