package com.aucorp.pocketsec.core.explorer

import kotlinx.coroutines.CancellationException
import java.io.Closeable
import java.io.File
import java.io.IOException
import java.io.InputStream
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.StandardOpenOption
import java.nio.file.attribute.PosixFilePermissions
import java.util.UUID

internal object ConfinedTmpSidecarHelper {

    fun prepareTmpDir(rootfsDir: File, purpose: String): File {
        val rootfsPath = rootfsDir.toPath()
        if (Files.isSymbolicLink(rootfsPath) || !rootfsDir.isDirectory) {
            throw SecurityException("Refusing to create $purpose: invalid rootfs directory '${rootfsDir.path}'.")
        }
        val canonicalRootfs = rootfsDir.canonicalFile

        val tmpDir = File(canonicalRootfs, "tmp")
        val tmpPath = tmpDir.toPath()
        if (Files.isSymbolicLink(tmpPath)) {
            throw SecurityException("Refusing to use symbolic link as container /tmp directory: ${tmpDir.path}")
        }
        if (!tmpDir.exists()) {
            tmpDir.mkdirs()
        }
        if (Files.isSymbolicLink(tmpPath) || !tmpDir.isDirectory) {
            throw IOException("Failed to prepare container /tmp directory at ${tmpDir.absolutePath}.")
        }
        val canonicalTmp = tmpDir.canonicalFile
        val expectedPrefix = canonicalRootfs.path + File.separator
        if (!canonicalTmp.path.startsWith(expectedPrefix)) {
            throw SecurityException("Container /tmp directory '${canonicalTmp.path}' escapes rootfs.")
        }
        return canonicalTmp
    }

    fun writePrivateFile0600(file: File, content: String) {
        val path = file.toPath()
        if (Files.isSymbolicLink(path)) {
            throw SecurityException("Refusing to write credential sidecar onto symbolic link.")
        }
        Files.deleteIfExists(path)

        val createdAtomically = runCatching {
            val attrs = PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------"))
            Files.createFile(path, attrs)
        }.isSuccess

        if (!createdAtomically) {
            Files.createFile(path)
        }

        // Enforce owner-only 0600 permissions even on filesystems where PosixFilePermissions is partial.
        file.setReadable(false, false)
        file.setReadable(true, true)
        file.setWritable(false, false)
        file.setWritable(true, true)
        file.setExecutable(false, false)

        Files.write(path, content.toByteArray(Charsets.UTF_8))
    }

    fun deleteFileSafely(file: File) {
        runCatching {
            val path = file.toPath()
            if (Files.exists(path, LinkOption.NOFOLLOW_LINKS) && !Files.isSymbolicLink(path)) {
                Files.deleteIfExists(path)
            }
        }
    }

    fun requireNoControlChars(value: String, fieldLabel: String) {
        if (value.any { ch -> ch == '\u0000' || ch == '\r' || ch == '\n' || ch.isISOControl() }) {
            throw IllegalArgumentException(
                "$fieldLabel must not contain newlines, NUL bytes, or control characters."
            )
        }
    }
}

/**
 * Zero-CLI-leak `0600` MariaDB option file sidecar (`--defaults-extra-file=/tmp/pocketsec-my-<uuid>.cnf`)
 * so passwords never appear in argv, `/proc/<pid>/cmdline`, Live Command Preview, or saved logs.
 */
class MariaDbCredentialSidecar private constructor(
    val hostFile: File,
    val guestFilePath: String,
) : Closeable {

    /**
     * Inserts `--defaults-extra-file=<guestFilePath>` as the VERY FIRST argument immediately after
     * `argv[0]` (`mariadb`), which MariaDB/MySQL requires for defaults-file options.
     */
    fun injectIntoArgv(argv: List<String>): List<String> {
        require(argv.isNotEmpty()) { "argv must not be empty." }
        return buildList(argv.size + 1) {
            add(argv.first())
            add("--defaults-extra-file=$guestFilePath")
            for (idx in 1 until argv.size) {
                add(argv[idx])
            }
        }
    }

    fun cleanup() {
        ConfinedTmpSidecarHelper.deleteFileSafely(hostFile)
    }

    override fun close() {
        cleanup()
    }

    companion object {
        private const val GUEST_TMP_DIR: String = "/tmp"
        private const val FILE_PREFIX: String = "pocketsec-my-"
        private const val FILE_SUFFIX: String = ".cnf"

        const val REDACTED_DEFAULTS_FLAG: String = "--defaults-extra-file=[redacted credential file]"

        fun create(
            rootfsDir: File,
            password: String,
        ): MariaDbCredentialSidecar {
            ConfinedTmpSidecarHelper.requireNoControlChars(password, "MariaDB password")
            val tmpDir = ConfinedTmpSidecarHelper.prepareTmpDir(rootfsDir, "MariaDB credential sidecar")
            val fileName = "$FILE_PREFIX${UUID.randomUUID()}$FILE_SUFFIX"
            val hostFile = File(tmpDir, fileName)
            val guestPath = "$GUEST_TMP_DIR/$fileName"

            val escaped = buildString(password.length) {
                for (ch in password) {
                    when (ch) {
                        '\\' -> append("\\\\")
                        '"' -> append("\\\"")
                        else -> append(ch)
                    }
                }
            }
            val content = "[client]\npassword=\"$escaped\"\n"
            ConfinedTmpSidecarHelper.writePrivateFile0600(hostFile, content)
            return MariaDbCredentialSidecar(
                hostFile = hostFile,
                guestFilePath = guestPath,
            )
        }

        /**
         * Returns a safe preview argv list with `[redacted credential file]` inserted right after `argv[0]`.
         */
        fun formatPreviewArgv(previewTokens: List<String>): List<String> {
            if (previewTokens.isEmpty()) return emptyList()
            return buildList(previewTokens.size + 1) {
                add(previewTokens.first())
                add(REDACTED_DEFAULTS_FLAG)
                for (idx in 1 until previewTokens.size) {
                    add(previewTokens[idx])
                }
            }
        }
    }
}

/**
 * Zero-CLI-leak `0600` Samba authentication file sidecar (`-A /tmp/pocketsec-smb-<uuid>.auth`)
 * so SMB credentials never appear in argv, `/proc/<pid>/cmdline`, Live Command Preview, or saved logs.
 */
class SmbAuthFileSidecar private constructor(
    val hostFile: File,
    val guestFilePath: String,
) : Closeable {

    fun cleanup() {
        ConfinedTmpSidecarHelper.deleteFileSafely(hostFile)
    }

    override fun close() {
        cleanup()
    }

    companion object {
        private const val GUEST_TMP_DIR: String = "/tmp"
        private const val FILE_PREFIX: String = "pocketsec-smb-"
        private const val FILE_SUFFIX: String = ".auth"

        const val REDACTED_AUTH_PATH: String = "[redacted auth file]"

        fun create(
            rootfsDir: File,
            username: String,
            password: String,
            domain: String? = null,
        ): SmbAuthFileSidecar {
            require(username.isNotBlank()) { "SMB username must not be blank when creating an auth file." }
            ConfinedTmpSidecarHelper.requireNoControlChars(username, "SMB username")
            ConfinedTmpSidecarHelper.requireNoControlChars(password, "SMB password")
            if (domain != null) {
                ConfinedTmpSidecarHelper.requireNoControlChars(domain, "SMB domain")
            }

            val tmpDir = ConfinedTmpSidecarHelper.prepareTmpDir(rootfsDir, "SMB auth sidecar")
            val fileName = "$FILE_PREFIX${UUID.randomUUID()}$FILE_SUFFIX"
            val hostFile = File(tmpDir, fileName)
            val guestPath = "$GUEST_TMP_DIR/$fileName"

            val content = buildString {
                append("username = ").append(username).append('\n')
                append("password = ").append(password).append('\n')
                if (!domain.isNullOrBlank()) {
                    append("domain = ").append(domain).append('\n')
                }
            }
            ConfinedTmpSidecarHelper.writePrivateFile0600(hostFile, content)
            return SmbAuthFileSidecar(
                hostFile = hostFile,
                guestFilePath = guestPath,
            )
        }
    }
}

/**
 * Zero-CLI-leak `0600` PostgreSQL `.pgpass` sidecar (`PGPASSFILE=/tmp/pocketsec-pgpass-<uuid>`)
 * so PostgreSQL passwords never appear in argv, `/proc/<pid>/cmdline`, Live Command Preview, or logs.
 */
class PgPassFileSidecar private constructor(
    val hostFile: File,
    val guestFilePath: String,
) : Closeable {

    fun cleanup() {
        ConfinedTmpSidecarHelper.deleteFileSafely(hostFile)
    }

    override fun close() {
        cleanup()
    }

    companion object {
        private const val GUEST_TMP_DIR: String = "/tmp"
        private const val FILE_PREFIX: String = "pocketsec-pgpass-"

        const val REDACTED_PGPASS_ENV: String = "PGPASSFILE=[redacted pgpass file]"

        /**
         * Escapes `\` and `:` per PostgreSQL libpq `.pgpass` specification.
         */
        fun escapePgPassField(value: String): String = buildString(value.length) {
            for (ch in value) {
                when (ch) {
                    '\\' -> append("\\\\")
                    ':' -> append("\\:")
                    else -> append(ch)
                }
            }
        }

        fun formatPreview(baseCommand: String): String =
            if (baseCommand.isBlank()) REDACTED_PGPASS_ENV else "$REDACTED_PGPASS_ENV $baseCommand"

        fun create(
            rootfsDir: File,
            host: String,
            port: Int? = null,
            database: String? = null,
            username: String,
            password: String,
        ): PgPassFileSidecar {
            val trimmedHost = host.trim()
            val trimmedUser = username.trim()
            require(trimmedHost.isNotBlank()) { "PostgreSQL host must not be blank when creating a .pgpass file." }
            require(trimmedUser.isNotBlank()) { "PostgreSQL username must not be blank when creating a .pgpass file." }
            if (port != null) {
                require(port in 1..65535) { "PostgreSQL port must be in 1..65535 (got $port)." }
            }
            ConfinedTmpSidecarHelper.requireNoControlChars(trimmedHost, "PostgreSQL host")
            if (database != null) {
                ConfinedTmpSidecarHelper.requireNoControlChars(database, "PostgreSQL database")
            }
            ConfinedTmpSidecarHelper.requireNoControlChars(trimmedUser, "PostgreSQL username")
            ConfinedTmpSidecarHelper.requireNoControlChars(password, "PostgreSQL password")

            val tmpDir = ConfinedTmpSidecarHelper.prepareTmpDir(rootfsDir, "PostgreSQL .pgpass sidecar")
            val fileName = "$FILE_PREFIX${UUID.randomUUID()}"
            val hostFile = File(tmpDir, fileName)
            val guestPath = "$GUEST_TMP_DIR/$fileName"

            val hostField = escapePgPassField(trimmedHost)
            val portField = port?.toString() ?: "*"
            val dbField = database?.trim()?.takeIf { it.isNotEmpty() }?.let(::escapePgPassField) ?: "*"
            val userField = escapePgPassField(trimmedUser)
            val passwordField = escapePgPassField(password)

            val content = "$hostField:$portField:$dbField:$userField:$passwordField\n"
            ConfinedTmpSidecarHelper.writePrivateFile0600(hostFile, content)
            return PgPassFileSidecar(
                hostFile = hostFile,
                guestFilePath = guestPath,
            )
        }
    }
}

/**
 * Confined `0600` OpenSSH `sftp -b` batch file sidecar (`/tmp/pocketsec-sftp-<uuid>.batch`)
 * with strict control-character validation and guaranteed cleanup.
 */
class SftpBatchFileSidecar private constructor(
    val hostFile: File,
    val guestFilePath: String,
) : Closeable {

    fun cleanup() {
        ConfinedTmpSidecarHelper.deleteFileSafely(hostFile)
    }

    override fun close() {
        cleanup()
    }

    companion object {
        private const val GUEST_TMP_DIR: String = "/tmp"
        private const val FILE_PREFIX: String = "pocketsec-sftp-"
        private const val FILE_SUFFIX: String = ".batch"

        const val REDACTED_BATCH_PATH: String = "[sftp batch file]"

        fun create(
            rootfsDir: File,
            batchLines: List<String>,
        ): SftpBatchFileSidecar {
            require(batchLines.isNotEmpty()) { "SFTP batch file must contain at least one command line." }
            for ((index, line) in batchLines.withIndex()) {
                require(line.isNotBlank()) { "SFTP batch line $index must not be blank." }
                ConfinedTmpSidecarHelper.requireNoControlChars(line, "SFTP batch line $index")
            }

            val tmpDir = ConfinedTmpSidecarHelper.prepareTmpDir(rootfsDir, "SFTP batch sidecar")
            val fileName = "$FILE_PREFIX${UUID.randomUUID()}$FILE_SUFFIX"
            val hostFile = File(tmpDir, fileName)
            val guestPath = "$GUEST_TMP_DIR/$fileName"

            val content = batchLines.joinToString(separator = "\n", postfix = "\n")
            ConfinedTmpSidecarHelper.writePrivateFile0600(hostFile, content)
            return SftpBatchFileSidecar(
                hostFile = hostFile,
                guestFilePath = guestPath,
            )
        }
    }
}

/**
 * Zero-CLI-leak `0600` temporary secret file sidecar (`/tmp/pocketsec-redis-auth-<uuid>`) used by
 * `RootChrootExecutionBackend` so `REDISCLI_AUTH` is loaded from a private file inside the chroot
 * and deleted immediately on exec without ever appearing in `su` / `env` `argv`.
 */
class RedisAuthEnvSidecar private constructor(
    val hostFile: File,
    val guestFilePath: String,
) : Closeable {

    fun cleanup() {
        ConfinedTmpSidecarHelper.deleteFileSafely(hostFile)
    }

    override fun close() {
        cleanup()
    }

    companion object {
        private const val GUEST_TMP_DIR: String = "/tmp"
        private const val FILE_PREFIX: String = "pocketsec-redis-auth-"

        fun create(
            rootfsDir: File,
            password: String,
        ): RedisAuthEnvSidecar {
            ConfinedTmpSidecarHelper.requireNoControlChars(password, "Redis auth password")
            val tmpDir = ConfinedTmpSidecarHelper.prepareTmpDir(rootfsDir, "Redis auth env sidecar")
            val fileName = "$FILE_PREFIX${UUID.randomUUID()}"
            val hostFile = File(tmpDir, fileName)
            val guestPath = "$GUEST_TMP_DIR/$fileName"

            ConfinedTmpSidecarHelper.writePrivateFile0600(hostFile, "$password\n")
            return RedisAuthEnvSidecar(
                hostFile = hostFile,
                guestFilePath = guestPath,
            )
        }
    }
}

/**
 * Zero-CLI-leak OpenSSH `SSH_ASKPASS` sidecar (`SSH_ASKPASS_REQUIRE=force`) staging a one-time
 * `0600` password file under `/tmp/pocketsec-sftp-pass-<uuid>` and a confined static `0700`
 * askpass helper at `/usr/local/bin/pocketsec-ssh-askpass`.
 *
 * The helper only responds to password/passphrase prompts, refuses host-key `yes/no` /
 * `authenticity` / `fingerprint` / `continue connecting` and unknown/OTP prompts, and immediately
 * unlinks the `0600` password file on first read.
 */
class SftpAskpassSidecar private constructor(
    val hostFile: File,
    val guestFilePath: String,
    val helperHostFile: File,
    val helperGuestPath: String,
) : Closeable {

    fun buildEnvironment(): Map<String, String> = mapOf(
        ENV_SSH_ASKPASS to helperGuestPath,
        ENV_SSH_ASKPASS_REQUIRE to ENV_SSH_ASKPASS_REQUIRE_FORCE,
        ENV_DISPLAY to ENV_DISPLAY_VALUE,
        ENV_SFTP_PASS_FILE to guestFilePath,
    )

    fun cleanup() {
        ConfinedTmpSidecarHelper.deleteFileSafely(hostFile)
    }

    override fun close() {
        cleanup()
    }

    companion object {
        private const val GUEST_TMP_DIR: String = "/tmp"
        private const val FILE_PREFIX: String = "pocketsec-sftp-pass-"
        private const val HELPER_FILE_NAME: String = "pocketsec-ssh-askpass"

        const val HELPER_RELATIVE_PATH: String = "usr/local/bin/pocketsec-ssh-askpass"
        const val HELPER_CONTAINER_PATH: String = "/usr/local/bin/pocketsec-ssh-askpass"
        const val ENV_SSH_ASKPASS: String = "SSH_ASKPASS"
        const val ENV_SSH_ASKPASS_REQUIRE: String = "SSH_ASKPASS_REQUIRE"
        const val ENV_SSH_ASKPASS_REQUIRE_FORCE: String = "force"
        const val ENV_DISPLAY: String = "DISPLAY"
        const val ENV_DISPLAY_VALUE: String = "pocketsec:0"
        const val ENV_SFTP_PASS_FILE: String = "POCKETSEC_SFTP_PASS_FILE"
        const val REDACTED_ASKPASS_ENV: String = "SSH_ASKPASS=[redacted sftp askpass]"
        val VALID_GUEST_PASS_FILE_REGEX: Regex = Regex("^/tmp/pocketsec-sftp-pass-[a-fA-F0-9-]+$")

        private const val HELPER_SCRIPT: String =
            "#!/bin/sh\n" +
                "prompt=\$(printf '%s' \"\$1\" | tr '[:upper:]' '[:lower:]')\n" +
                "case \"\$prompt\" in\n" +
                "  *yes/no*|*authenticity*|*fingerprint*|*\"continue connecting\"*|*one-time*|*\"one time\"*|*otp*|*2fa*|*totp*|*\"verification code\"*)\n" +
                "    exit 1\n" +
                "    ;;\n" +
                "  *password*|*passphrase*)\n" +
                "    ;;\n" +
                "  *)\n" +
                "    exit 1\n" +
                "    ;;\n" +
                "esac\n" +
                "case \"\${POCKETSEC_SFTP_PASS_FILE:-}\" in\n" +
                "  *..*)\n" +
                "    exit 1\n" +
                "    ;;\n" +
                "  */pocketsec-sftp-pass-*)\n" +
                "    ;;\n" +
                "  *)\n" +
                "    exit 1\n" +
                "    ;;\n" +
                "esac\n" +
                "if [ -L \"\$POCKETSEC_SFTP_PASS_FILE\" ] || [ ! -f \"\$POCKETSEC_SFTP_PASS_FILE\" ]; then\n" +
                "  exit 1\n" +
                "fi\n" +
                "IFS= read -r pw < \"\$POCKETSEC_SFTP_PASS_FILE\" || { rm -f -- \"\$POCKETSEC_SFTP_PASS_FILE\"; exit 1; }\n" +
                "rm -f -- \"\$POCKETSEC_SFTP_PASS_FILE\"\n" +
                "printf '%s\\n' \"\$pw\"\n"

        fun formatPreview(baseCommand: String): String =
            if (baseCommand.isBlank()) REDACTED_ASKPASS_ENV else "$REDACTED_ASKPASS_ENV $baseCommand"

        fun create(
            rootfsDir: File,
            password: String,
        ): SftpAskpassSidecar {
            require(password.isNotEmpty()) {
                "SFTP password must not be empty when creating an askpass sidecar."
            }
            ConfinedTmpSidecarHelper.requireNoControlChars(password, "SFTP password")

            val tmpDir = ConfinedTmpSidecarHelper.prepareTmpDir(rootfsDir, "SFTP askpass sidecar")
            val canonicalRootfs = rootfsDir.canonicalFile
            val helperHostFile = ensureAskpassHelper(canonicalRootfs)

            val fileName = "$FILE_PREFIX${UUID.randomUUID()}"
            val hostFile = File(tmpDir, fileName)
            val guestPath = "$GUEST_TMP_DIR/$fileName"

            ConfinedTmpSidecarHelper.writePrivateFile0600(hostFile, "$password\n")
            return SftpAskpassSidecar(
                hostFile = hostFile,
                guestFilePath = guestPath,
                helperHostFile = helperHostFile,
                helperGuestPath = HELPER_CONTAINER_PATH,
            )
        }

        private fun ensureAskpassHelper(canonicalRootfs: File): File {
            val expectedPrefix = canonicalRootfs.path + File.separator
            var currentDir = canonicalRootfs
            for (segment in listOf("usr", "local", "bin")) {
                val next = File(currentDir, segment)
                val nextPath = next.toPath()
                if (Files.isSymbolicLink(nextPath)) {
                    throw SecurityException(
                        "Refusing to traverse symbolic link while staging SFTP askpass helper: ${next.path}"
                    )
                }
                if (!next.exists()) {
                    next.mkdir()
                }
                if (Files.isSymbolicLink(nextPath) || !Files.isDirectory(nextPath, LinkOption.NOFOLLOW_LINKS)) {
                    throw IOException("Failed to prepare directory for SFTP askpass helper: ${next.path}")
                }
                val canonicalNext = next.canonicalFile
                if (!canonicalNext.path.startsWith(expectedPrefix)) {
                    throw SecurityException(
                        "SFTP askpass helper directory '${canonicalNext.path}' escapes rootfs."
                    )
                }
                currentDir = canonicalNext
            }

            val helperFile = File(currentDir, HELPER_FILE_NAME)
            val helperPath = helperFile.toPath()
            if (Files.isSymbolicLink(helperPath)) {
                throw SecurityException("Refusing to overwrite symbolic link at ${helperFile.path}")
            }
            val canonicalHelper = helperFile.canonicalFile
            if (!canonicalHelper.path.startsWith(expectedPrefix)) {
                throw SecurityException("SFTP askpass helper path '${canonicalHelper.path}' escapes rootfs.")
            }

            val desiredBytes = HELPER_SCRIPT.toByteArray(Charsets.UTF_8)
            val needsWrite = !Files.isRegularFile(helperPath, LinkOption.NOFOLLOW_LINKS) ||
                !runCatching { Files.readAllBytes(helperPath).contentEquals(desiredBytes) }.getOrDefault(false)

            if (needsWrite) {
                Files.deleteIfExists(helperPath)
                val createdAtomically = runCatching {
                    val attrs = PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------"))
                    Files.createFile(helperPath, attrs)
                }.isSuccess
                if (!createdAtomically) {
                    Files.createFile(helperPath)
                }
                Files.write(helperPath, desiredBytes)
            }

            helperFile.setReadable(false, false)
            helperFile.setReadable(true, true)
            helperFile.setWritable(false, false)
            helperFile.setWritable(true, true)
            helperFile.setExecutable(false, false)
            helperFile.setExecutable(true, true)
            return helperFile
        }
    }
}

/**
 * Typed I/O exception thrown when a user-selected document for remote SFTP/SMB upload exceeds
 * [RemoteFileExplorerCaps.MAX_UPLOAD_BYTES].
 */
class RemoteUploadTooLargeException(
    val maxBytes: Long,
    message: String,
) : IOException(message)

/**
 * Pure-JVM resolver validating SAF document display names (or fallback URI segments) for safe
 * remote SFTP/SMB uploads without silently stripping traversal or injection characters from
 * `DISPLAY_NAME`.
 */
object RemoteUploadNameResolver {

    fun extractAndValidateBaseName(
        rawDisplayName: String?,
        fallbackUriSegment: String? = null,
        validateSegment: (String) -> String,
    ): String {
        if (rawDisplayName != null && (rawDisplayName.isNotBlank() || rawDisplayName.any(Char::isISOControl))) {
            return validateSegment(rawDisplayName)
        }
        if (!fallbackUriSegment.isNullOrBlank()) {
            val leaf = fallbackUriSegment
                .substringAfterLast(':')
                .substringAfterLast('/')
                .substringAfterLast('\\')
            if (leaf.isNotBlank()) {
                return validateSegment(leaf)
            }
        }
        throw IllegalArgumentException("Unable to determine a valid remote filename for the selected document.")
    }
}

/**
 * Confined, symlink-safe `0600` temporary upload staging file under
 * `<rootfs>/tmp/pocketsec-upload-<uuid>.tmp` strictly enforcing
 * [RemoteFileExplorerCaps.MAX_UPLOAD_BYTES] (25 MiB) and guaranteed cleanup.
 */
class RemoteUploadSidecar private constructor(
    val hostFile: File,
    val guestFilePath: String,
    val sizeBytes: Long,
) : Closeable {

    fun cleanup() {
        ConfinedTmpSidecarHelper.deleteFileSafely(hostFile)
    }

    override fun close() {
        cleanup()
    }

    companion object {
        private const val GUEST_TMP_DIR: String = "/tmp"
        private const val STREAM_BUFFER_BYTES: Int = 16_384

        const val FILE_PREFIX: String = "pocketsec-upload-"
        const val FILE_SUFFIX: String = ".tmp"
        val VALID_GUEST_UPLOAD_PATH_REGEX: Regex =
            Regex("""^/tmp/pocketsec-upload-[a-fA-F0-9-]+\.tmp$""")

        fun isValidGuestUploadPath(path: String): Boolean =
            VALID_GUEST_UPLOAD_PATH_REGEX.matches(path)

        @Throws(IOException::class)
        fun stageFromStream(
            rootfsDir: File,
            inputStream: InputStream,
            reportedSizeBytes: Long? = null,
            maxBytes: Long = RemoteFileExplorerCaps.MAX_UPLOAD_BYTES,
            isCancelled: () -> Boolean = { false },
        ): RemoteUploadSidecar {
            require(maxBytes > 0L) { "maxBytes must be positive." }
            if (isCancelled()) {
                throw CancellationException("Upload staging cancelled.")
            }
            if (reportedSizeBytes != null && reportedSizeBytes > maxBytes) {
                throw RemoteUploadTooLargeException(
                    maxBytes = maxBytes,
                    message = buildTooLargeMessage(maxBytes),
                )
            }

            val canonicalTmp = ConfinedTmpSidecarHelper.prepareTmpDir(rootfsDir, "remote upload sidecar")
            val fileName = "$FILE_PREFIX${UUID.randomUUID()}$FILE_SUFFIX"
            val hostFile = File(canonicalTmp, fileName)
            val guestPath = "$GUEST_TMP_DIR/$fileName"
            val hostPath = hostFile.toPath()

            if (Files.isSymbolicLink(hostPath)) {
                throw SecurityException("Refusing to stage remote upload onto symbolic link.")
            }
            val canonicalHost = hostFile.canonicalFile
            if (!canonicalHost.path.startsWith(canonicalTmp.path + File.separator)) {
                throw SecurityException("Staged upload file '${canonicalHost.path}' escapes container /tmp.")
            }

            var totalBytes = 0L
            try {
                if (isCancelled()) {
                    throw CancellationException("Upload staging cancelled.")
                }
                val createdAtomically = runCatching {
                    val attrs = PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------"))
                    Files.createFile(hostPath, attrs)
                }.isSuccess
                if (!createdAtomically) {
                    Files.createFile(hostPath)
                }

                hostFile.setReadable(false, false)
                hostFile.setReadable(true, true)
                hostFile.setWritable(false, false)
                hostFile.setWritable(true, true)
                hostFile.setExecutable(false, false)

                if (Files.isSymbolicLink(hostPath) || !Files.isRegularFile(hostPath, LinkOption.NOFOLLOW_LINKS)) {
                    throw SecurityException("Staged upload file is not a regular file.")
                }

                val buffer = ByteArray(STREAM_BUFFER_BYTES)
                inputStream.use { input ->
                    Files.newOutputStream(
                        hostPath,
                        StandardOpenOption.WRITE,
                        StandardOpenOption.TRUNCATE_EXISTING,
                    ).use { out ->
                        while (true) {
                            if (isCancelled()) {
                                throw CancellationException("Upload staging cancelled.")
                            }
                            val read = input.read(buffer)
                            if (isCancelled()) {
                                throw CancellationException("Upload staging cancelled.")
                            }
                            if (read < 0) break
                            if (read > 0) {
                                totalBytes += read
                                if (totalBytes > maxBytes) {
                                    throw RemoteUploadTooLargeException(
                                        maxBytes = maxBytes,
                                        message = buildTooLargeMessage(maxBytes),
                                    )
                                }
                                out.write(buffer, 0, read)
                            }
                        }
                        out.flush()
                    }
                }
            } catch (t: Throwable) {
                ConfinedTmpSidecarHelper.deleteFileSafely(hostFile)
                throw t
            }

            return RemoteUploadSidecar(
                hostFile = hostFile,
                guestFilePath = guestPath,
                sizeBytes = totalBytes,
            )
        }

        private fun buildTooLargeMessage(maxBytes: Long): String {
            val mib = maxBytes / (1024L * 1024L)
            return if (mib > 0L && maxBytes % (1024L * 1024L) == 0L) {
                "Selected file exceeds maximum upload limit ($mib MiB)."
            } else {
                "Selected file exceeds maximum upload limit ($maxBytes bytes)."
            }
        }
    }
}
