package com.aucorp.pocketsec.core.explorer

import java.io.Closeable
import java.io.File
import java.io.IOException
import java.nio.file.Files
import java.nio.file.LinkOption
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
