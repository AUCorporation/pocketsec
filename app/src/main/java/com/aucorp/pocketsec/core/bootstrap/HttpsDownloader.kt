package com.aucorp.pocketsec.core.bootstrap

import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import java.io.File
import java.io.IOException
import java.net.HttpURLConnection
import java.net.MalformedURLException
import java.net.URL
import java.nio.file.AtomicMoveNotSupportedException
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import javax.net.ssl.HttpsURLConnection
import kotlin.coroutines.coroutineContext

/**
 * Typed exceptions for HTTPS download failures.
 */
sealed class DownloadException(
    message: String,
    cause: Throwable? = null,
) : IOException(message, cause) {
    class InsecureUrlException(message: String) : DownloadException(message)
    class HttpStatusException(val statusCode: Int, message: String) : DownloadException(message)
    class TooManyRedirectsException(message: String) : DownloadException(message)
    class MaxSizeExceededException(val maxBytes: Long, message: String) : DownloadException(message)
}

/**
 * Progress snapshot emitted during an HTTPS download.
 */
data class DownloadProgress(
    val bytesDownloaded: Long,
    val totalBytes: Long?,
)

/**
 * HTTPS-only, SHA-256-verified file downloader abstraction.
 */
interface HttpsDownloader {
    suspend fun downloadVerified(
        url: String,
        destinationFile: File,
        expectedSha256: String,
        maxBytes: Long = DEFAULT_MAX_BYTES,
        onProgress: (DownloadProgress) -> Unit = {},
    ): File

    companion object {
        const val DEFAULT_MAX_BYTES: Long = 50L * 1024L * 1024L
    }
}

/**
 * [HttpURLConnection]-backed [HttpsDownloader] enforcing HTTPS on the initial URL and
 * every manual redirect hop, bounded download size, `.part` staging, and mandatory SHA-256 check.
 */
class HttpUrlConnectionDownloader(
    private val connectTimeoutMs: Int = DEFAULT_CONNECT_TIMEOUT_MS,
    private val readTimeoutMs: Int = DEFAULT_READ_TIMEOUT_MS,
    private val maxRedirects: Int = DEFAULT_MAX_REDIRECTS,
    private val userAgent: String = DEFAULT_USER_AGENT,
    private val dispatcher: CoroutineDispatcher = Dispatchers.IO,
) : HttpsDownloader {

    override suspend fun downloadVerified(
        url: String,
        destinationFile: File,
        expectedSha256: String,
        maxBytes: Long,
        onProgress: (DownloadProgress) -> Unit,
    ): File = withContext(dispatcher) {
        require(maxBytes > 0L) { "maxBytes must be positive." }
        require(Sha256Verifier.isValidHexDigest(expectedSha256)) {
            "Expected SHA-256 digest must be a 64-character hexadecimal string."
        }

        val initialUrl = parseStrictHttpsUrl(url)
        val parentDir = destinationFile.absoluteFile.parentFile
            ?: throw IOException("Destination file has no parent directory: ${destinationFile.path}")
        if (!parentDir.exists() && !parentDir.mkdirs()) {
            throw IOException("Failed to create parent directory: ${parentDir.path}")
        }

        val partFile = File(parentDir, "${destinationFile.name}.part")
        runCatching { partFile.delete() }

        try {
            downloadWithManualRedirects(
                initialUrl = initialUrl,
                partFile = partFile,
                maxBytes = maxBytes,
                onProgress = onProgress,
            )

            Sha256Verifier.verifyOrThrow(
                file = partFile,
                expectedSha256 = expectedSha256,
                deleteOnFailure = true,
            )

            moveAtomically(partFile, destinationFile)
            destinationFile
        } catch (t: Throwable) {
            runCatching { partFile.delete() }
            throw t
        }
    }

    private suspend fun downloadWithManualRedirects(
        initialUrl: URL,
        partFile: File,
        maxBytes: Long,
        onProgress: (DownloadProgress) -> Unit,
    ) {
        var currentUrl = initialUrl
        var redirects = 0

        while (true) {
            coroutineContext.ensureActive()
            val connection = (currentUrl.openConnection() as? HttpsURLConnection)
                ?: throw DownloadException.InsecureUrlException(
                    "URL did not open an HTTPS (TLS) connection: $currentUrl"
                )

            val cancelHandle = coroutineContext[Job]?.invokeOnCompletion { cause ->
                if (cause != null) {
                    runCatching { connection.disconnect() }
                }
            }

            try {
                connection.instanceFollowRedirects = false
                connection.connectTimeout = connectTimeoutMs
                connection.readTimeout = readTimeoutMs
                connection.requestMethod = "GET"
                connection.setRequestProperty("User-Agent", userAgent)
                connection.setRequestProperty("Accept-Encoding", "identity")
                connection.connect()

                val statusCode = connection.responseCode
                if (statusCode in REDIRECT_STATUS_CODES) {
                    val location = connection.getHeaderField("Location")
                        ?: throw DownloadException.HttpStatusException(
                            statusCode,
                            "Redirect response ($statusCode) missing Location header."
                        )
                    redirects += 1
                    if (redirects > maxRedirects) {
                        throw DownloadException.TooManyRedirectsException(
                            "Exceeded maximum of $maxRedirects redirects."
                        )
                    }
                    val resolved = try {
                        URL(currentUrl, location)
                    } catch (e: MalformedURLException) {
                        throw DownloadException.InsecureUrlException(
                            "Malformed redirect URL: $location"
                        )
                    }
                    if (!resolved.protocol.equals("https", ignoreCase = true) || resolved.host.isNullOrBlank()) {
                        throw DownloadException.InsecureUrlException(
                            "Refusing redirect to non-HTTPS URL: $resolved"
                        )
                    }
                    currentUrl = resolved
                    continue
                }

                if (statusCode != HttpURLConnection.HTTP_OK) {
                    throw DownloadException.HttpStatusException(
                        statusCode,
                        "Unexpected HTTP status $statusCode downloading $currentUrl"
                    )
                }

                val declaredLength = connection.contentLengthLong.takeIf { it >= 0L }
                if (declaredLength != null && declaredLength > maxBytes) {
                    throw DownloadException.MaxSizeExceededException(
                        maxBytes,
                        "Declared content length ($declaredLength bytes) exceeds limit ($maxBytes bytes)."
                    )
                }

                connection.inputStream.use { input ->
                    partFile.outputStream().use { output ->
                        val buffer = ByteArray(BUFFER_SIZE)
                        var totalRead = 0L
                        while (true) {
                            coroutineContext.ensureActive()
                            val read = input.read(buffer)
                            if (read == -1) break
                            if (read > 0) {
                                totalRead += read
                                if (totalRead > maxBytes) {
                                    throw DownloadException.MaxSizeExceededException(
                                        maxBytes,
                                        "Download exceeded maximum allowed size ($maxBytes bytes)."
                                    )
                                }
                                output.write(buffer, 0, read)
                                onProgress(DownloadProgress(totalRead, declaredLength))
                            }
                        }
                        output.flush()
                    }
                }
                return
            } finally {
                cancelHandle?.dispose()
                connection.disconnect()
            }
        }
    }

    private fun parseStrictHttpsUrl(rawUrl: String): URL {
        val parsed = try {
            URL(rawUrl)
        } catch (e: MalformedURLException) {
            throw DownloadException.InsecureUrlException("Malformed URL: $rawUrl")
        }
        if (!parsed.protocol.equals("https", ignoreCase = true) || parsed.host.isNullOrBlank()) {
            throw DownloadException.InsecureUrlException(
                "Only HTTPS URLs with a valid host are permitted: $rawUrl"
            )
        }
        return parsed
    }

    private fun moveAtomically(source: File, target: File) {
        try {
            Files.move(
                source.toPath(),
                target.toPath(),
                StandardCopyOption.REPLACE_EXISTING,
                StandardCopyOption.ATOMIC_MOVE,
            )
        } catch (_: AtomicMoveNotSupportedException) {
            Files.move(
                source.toPath(),
                target.toPath(),
                StandardCopyOption.REPLACE_EXISTING,
            )
        }
    }

    companion object {
        private const val BUFFER_SIZE = 8192
        private const val DEFAULT_CONNECT_TIMEOUT_MS = 15_000
        private const val DEFAULT_READ_TIMEOUT_MS = 30_000
        private const val DEFAULT_MAX_REDIRECTS = 5
        private const val DEFAULT_USER_AGENT = "PocketSec/0.1.0"
        private val REDIRECT_STATUS_CODES = setOf(301, 302, 303, 307, 308)
    }
}
