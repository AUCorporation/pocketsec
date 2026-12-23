package com.aucorp.pocketsec.core.bootstrap

import java.io.File
import java.io.IOException
import java.io.InputStream
import java.security.MessageDigest

/**
 * Thrown when a downloaded or cached artifact fails SHA-256 verification.
 */
class ChecksumMismatchException(
    val expectedSha256: String,
    val actualSha256: String,
    message: String = "SHA-256 mismatch: expected $expectedSha256, actual $actualSha256",
) : IOException(message)

/**
 * Result of verifying a file against an expected SHA-256 digest.
 */
sealed class Sha256VerificationResult {
    data class Verified(val sha256: String) : Sha256VerificationResult()
    data class Mismatch(val expected: String, val actual: String) : Sha256VerificationResult()
}

/**
 * Streaming SHA-256 calculator and constant-time verifier.
 */
object Sha256Verifier {

    private const val BUFFER_SIZE = 8192
    private val SHA256_HEX_REGEX = Regex("^[a-fA-F0-9]{64}$")
    private val HEX_CHARS = "0123456789abcdef".toCharArray()

    /**
     * Validates that [sha256] is a 64-character hexadecimal string.
     */
    fun isValidHexDigest(sha256: String): Boolean = SHA256_HEX_REGEX.matches(sha256)

    /**
     * Computes the lowercase hexadecimal SHA-256 digest of [input] using an 8 KB streaming buffer.
     */
    fun computeSha256(input: InputStream): String = bytesToHex(computeDigestBytes(input))

    /**
     * Computes the lowercase hexadecimal SHA-256 digest of [file] using an 8 KB streaming buffer.
     */
    fun computeSha256(file: File): String = file.inputStream().use(::computeSha256)

    /**
     * Verifies [file] against [expectedSha256] using constant-time [MessageDigest.isEqual].
     *
     * Deletes [file] automatically when [deleteOnFailure] is true and verification fails or throws.
     */
    fun verify(
        file: File,
        expectedSha256: String,
        deleteOnFailure: Boolean = true,
    ): Sha256VerificationResult {
        if (!isValidHexDigest(expectedSha256)) {
            if (deleteOnFailure) {
                runCatching { file.delete() }
            }
            throw IllegalArgumentException(
                "Expected SHA-256 digest must be a 64-character hexadecimal string."
            )
        }

        val normalizedExpected = expectedSha256.lowercase()
        val expectedBytes = hexToBytes(normalizedExpected)

        val actualBytes = try {
            file.inputStream().use(::computeDigestBytes)
        } catch (t: Throwable) {
            if (deleteOnFailure) {
                runCatching { file.delete() }
            }
            throw t
        }

        val actualHex = bytesToHex(actualBytes)
        return if (MessageDigest.isEqual(actualBytes, expectedBytes)) {
            Sha256VerificationResult.Verified(actualHex)
        } else {
            if (deleteOnFailure) {
                runCatching { file.delete() }
            }
            Sha256VerificationResult.Mismatch(
                expected = normalizedExpected,
                actual = actualHex,
            )
        }
    }

    /**
     * Verifies [file] against [expectedSha256], returning the lowercase digest or throwing
     * [ChecksumMismatchException] on mismatch.
     */
    fun verifyOrThrow(
        file: File,
        expectedSha256: String,
        deleteOnFailure: Boolean = true,
    ): String {
        return when (val result = verify(file, expectedSha256, deleteOnFailure)) {
            is Sha256VerificationResult.Verified -> result.sha256
            is Sha256VerificationResult.Mismatch -> throw ChecksumMismatchException(
                expectedSha256 = result.expected,
                actualSha256 = result.actual,
            )
        }
    }

    private fun computeDigestBytes(input: InputStream): ByteArray {
        val digest = MessageDigest.getInstance("SHA-256")
        val buffer = ByteArray(BUFFER_SIZE)
        while (true) {
            val read = input.read(buffer)
            if (read == -1) break
            if (read > 0) {
                digest.update(buffer, 0, read)
            }
        }
        return digest.digest()
    }

    private fun bytesToHex(bytes: ByteArray): String {
        val chars = CharArray(bytes.size * 2)
        for (i in bytes.indices) {
            val v = bytes[i].toInt() and 0xFF
            chars[i * 2] = HEX_CHARS[v ushr 4]
            chars[i * 2 + 1] = HEX_CHARS[v and 0x0F]
        }
        return String(chars)
    }

    private fun hexToBytes(hex: String): ByteArray {
        val out = ByteArray(hex.length / 2)
        for (i in out.indices) {
            val high = Character.digit(hex[i * 2], 16)
            val low = Character.digit(hex[i * 2 + 1], 16)
            out[i] = ((high shl 4) or low).toByte()
        }
        return out
    }
}
