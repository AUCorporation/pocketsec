package com.aucorp.pocketsec.core.explorer

import com.aucorp.pocketsec.domain.model.InputFormat
import com.aucorp.pocketsec.domain.validator.InputValidator
import com.aucorp.pocketsec.domain.validator.ValidationResult
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.withContext
import org.xml.sax.Attributes
import org.xml.sax.InputSource
import org.xml.sax.SAXException
import org.xml.sax.helpers.DefaultHandler
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.Closeable
import java.io.File
import java.io.IOException
import java.io.InputStream
import java.nio.file.Files
import java.nio.file.LinkOption
import java.util.Locale
import java.util.UUID
import javax.xml.XMLConstants
import javax.xml.parsers.SAXParserFactory

/**
 * Structured representation of a single Nmap `<port>` element.
 */
data class NmapPortResult(
    val port: Int,
    val protocol: String,
    val state: String,
    val serviceName: String,
    val product: String,
    val version: String,
) {
    val isOpen: Boolean
        get() = state.equals("open", ignoreCase = true)

    val serviceSummary: String
        get() = listOf(serviceName, product, version)
            .map { it.trim() }
            .filter { it.isNotEmpty() }
            .joinToString(" ")
}

/**
 * Structured representation of a single Nmap `<host>` element.
 */
data class NmapHostResult(
    val address: String,
    val hostname: String?,
    val status: String,
    val ports: List<NmapPortResult>,
)

/**
 * Bounded parse outcome produced by [NmapXmlParser].
 */
data class NmapScanSummary(
    val hosts: List<NmapHostResult>,
    val truncated: Boolean = false,
    val parseError: String? = null,
)

/**
 * Hardened, XXE-disabled, memory-bounded Nmap XML parser using JDK/Android built-in SAX.
 */
object NmapXmlParser {

    const val MAX_XML_BYTES: Int = 4 * 1024 * 1024
    const val MAX_HOSTS: Int = 256
    const val MAX_PORTS_PER_HOST: Int = 1024

    // Nmap -oX emits a bare `<!DOCTYPE nmaprun>` with no internal subset or external DTD.
    private val BARE_NMAPRUN_DOCTYPE_REGEX = Regex("""<!DOCTYPE\s+nmaprun\s*>""", RegexOption.IGNORE_CASE)
    private val FORBIDDEN_DTD_REGEX = Regex("""<!(?:DOCTYPE|ENTITY)\b""", RegexOption.IGNORE_CASE)

    internal sealed interface FileReadOutcome {
        class Bytes(val bytes: ByteArray) : FileReadOutcome
        class Error(val summary: NmapScanSummary) : FileReadOutcome
    }

    internal fun readValidatedFileBytes(file: File): FileReadOutcome {
        val path = file.toPath()
        if (Files.isSymbolicLink(path)) {
            return FileReadOutcome.Error(
                NmapScanSummary(
                    hosts = emptyList(),
                    parseError = "Refusing to parse symbolic link as Nmap XML.",
                )
            )
        }
        if (!file.isFile || !file.canRead()) {
            return FileReadOutcome.Error(
                NmapScanSummary(
                    hosts = emptyList(),
                    parseError = "Nmap XML output file is missing or unreadable.",
                )
            )
        }
        if (file.length() > MAX_XML_BYTES.toLong()) {
            return FileReadOutcome.Error(
                NmapScanSummary(
                    hosts = emptyList(),
                    parseError = "Nmap XML output exceeds maximum safe size (${MAX_XML_BYTES / (1024 * 1024)} MiB).",
                )
            )
        }
        val bytes = try {
            file.inputStream().use { readBoundedBytes(it, MAX_XML_BYTES) }
        } catch (e: IOException) {
            return FileReadOutcome.Error(
                NmapScanSummary(
                    hosts = emptyList(),
                    parseError = e.message ?: "Failed to read Nmap XML file.",
                )
            )
        } ?: return FileReadOutcome.Error(
            NmapScanSummary(
                hosts = emptyList(),
                parseError = "Nmap XML output exceeds maximum safe size (${MAX_XML_BYTES / (1024 * 1024)} MiB).",
            )
        )
        return FileReadOutcome.Bytes(bytes)
    }

    fun parseFile(file: File): NmapScanSummary {
        return when (val outcome = readValidatedFileBytes(file)) {
            is FileReadOutcome.Error -> outcome.summary
            is FileReadOutcome.Bytes -> parseBytes(outcome.bytes)
        }
    }

    fun parse(xml: String): NmapScanSummary {
        val bytes = xml.toByteArray(Charsets.UTF_8)
        return parseBytes(bytes)
    }

    suspend fun parseBytesAsync(
        bytes: ByteArray,
        dispatcher: CoroutineDispatcher = Dispatchers.Default,
    ): NmapScanSummary = withContext(dispatcher) {
        parseBytes(bytes)
    }

    fun parseBytes(bytes: ByteArray): NmapScanSummary {
        if (bytes.size > MAX_XML_BYTES) {
            return NmapScanSummary(
                hosts = emptyList(),
                parseError = "Nmap XML output exceeds maximum safe size (${MAX_XML_BYTES / (1024 * 1024)} MiB).",
            )
        }
        if (bytes.isEmpty()) {
            return NmapScanSummary(
                hosts = emptyList(),
                parseError = "Nmap XML output is empty.",
            )
        }

        val rawText = bytes.toString(Charsets.UTF_8)
        if (rawText.isBlank()) {
            return NmapScanSummary(
                hosts = emptyList(),
                parseError = "Nmap XML output is empty.",
            )
        }

        // Defense-in-depth #1: reject all ENTITY declarations and any DOCTYPE other than Nmap's
        // bare parameter-free `<!DOCTYPE nmaprun>`, then strip that bare marker before strict SAX.
        val sanitizedXml = stripBenignNmapDoctype(rawText)
        if (FORBIDDEN_DTD_REGEX.containsMatchIn(sanitizedXml)) {
            return NmapScanSummary(
                hosts = emptyList(),
                parseError = "XML DOCTYPE/ENTITY declarations are disallowed for XXE safety.",
            )
        }

        return try {
            val factory = createHardenedSaxFactory()
            val parser = factory.newSAXParser()
            val handler = NmapSaxHandler()
            val input = InputSource(ByteArrayInputStream(sanitizedXml.toByteArray(Charsets.UTF_8)))
            input.encoding = Charsets.UTF_8.name()
            parser.parse(input, handler)
            NmapScanSummary(
                hosts = handler.hosts.toList(),
                truncated = handler.truncated,
                parseError = null,
            )
        } catch (e: Exception) {
            NmapScanSummary(
                hosts = emptyList(),
                truncated = false,
                parseError = e.message ?: "Failed to parse Nmap XML output.",
            )
        }
    }

    private fun stripBenignNmapDoctype(rawXml: String): String {
        if (rawXml.contains("<!ENTITY", ignoreCase = true)) {
            return rawXml
        }
        return BARE_NMAPRUN_DOCTYPE_REGEX.replaceFirst(rawXml, "")
    }

    private fun createHardenedSaxFactory(): SAXParserFactory {
        val factory = SAXParserFactory.newInstance()
        factory.isValidating = false
        factory.isNamespaceAware = false
        runCatching { factory.isXIncludeAware = false }
        // Apply all standard XXE/DTD hardening features; Android's Expat driver may not recognize
        // every Xerces URI, so each feature is attempted independently alongside pre-scan + EntityResolver.
        runCatching { factory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true) }
        runCatching { factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true) }
        runCatching { factory.setFeature("http://xml.org/sax/features/external-general-entities", false) }
        runCatching { factory.setFeature("http://xml.org/sax/features/external-parameter-entities", false) }
        runCatching { factory.setFeature("http://apache.org/xml/features/nonvalidating/load-external-dtd", false) }
        return factory
    }

    private fun readBoundedBytes(stream: InputStream, maxBytes: Int): ByteArray? {
        val out = ByteArrayOutputStream(minOf(maxBytes, 16_384))
        val buffer = ByteArray(8_192)
        var total = 0
        while (true) {
            val read = stream.read(buffer)
            if (read < 0) break
            total += read
            if (total > maxBytes) {
                return null
            }
            out.write(buffer, 0, read)
        }
        return out.toByteArray()
    }

    private class NmapSaxHandler : DefaultHandler() {
        val hosts = ArrayList<NmapHostResult>()
        var truncated: Boolean = false

        private var inHost = false
        private var skipCurrentHost = false
        private var inHostnames = false
        private var inPorts = false
        private var inPort = false
        private var skipCurrentPort = false

        private var hostAddress = ""
        private var hostAddressIsIp = false
        private var hostName: String? = null
        private var hostStatus = ""
        private var hostPorts = ArrayList<NmapPortResult>()

        private var portId = -1
        private var portProtocol = ""
        private var portState = ""
        private var serviceName = ""
        private var serviceProduct = ""
        private var serviceVersion = ""

        override fun resolveEntity(publicId: String?, systemId: String?): InputSource {
            throw SAXException("External XML entity resolution is disabled.")
        }

        override fun startElement(
            uri: String?,
            localName: String?,
            qName: String?,
            attributes: Attributes?,
        ) {
            val tag = (qName ?: localName).orEmpty().lowercase(Locale.ROOT)
            val attrs = attributes ?: return

            when (tag) {
                "host" -> {
                    inHost = true
                    if (hosts.size >= MAX_HOSTS) {
                        truncated = true
                        skipCurrentHost = true
                    } else {
                        skipCurrentHost = false
                        hostAddress = ""
                        hostAddressIsIp = false
                        hostName = null
                        hostStatus = ""
                        hostPorts = ArrayList()
                    }
                }

                "status" -> if (inHost && !skipCurrentHost && !inPort) {
                    hostStatus = attrs.getValue("state").orEmpty().trim()
                }

                "address" -> if (inHost && !skipCurrentHost && !inPort) {
                    val addr = attrs.getValue("addr").orEmpty().trim()
                    val addrType = attrs.getValue("addrtype").orEmpty().trim().lowercase(Locale.ROOT)
                    if (addr.isNotEmpty()) {
                        val isIp = addrType == "ipv4" || addrType == "ipv6"
                        if (hostAddress.isEmpty() || (isIp && !hostAddressIsIp)) {
                            hostAddress = addr
                            hostAddressIsIp = isIp
                        }
                    }
                }

                "hostnames" -> if (inHost && !skipCurrentHost) {
                    inHostnames = true
                }

                "hostname" -> if (inHost && !skipCurrentHost && inHostnames && hostName == null) {
                    val name = attrs.getValue("name").orEmpty().trim()
                    if (name.isNotEmpty()) {
                        hostName = name
                    }
                }

                "ports" -> if (inHost && !skipCurrentHost) {
                    inPorts = true
                }

                "port" -> if (inHost && !skipCurrentHost && inPorts) {
                    inPort = true
                    if (hostPorts.size >= MAX_PORTS_PER_HOST) {
                        truncated = true
                        skipCurrentPort = true
                    } else {
                        skipCurrentPort = false
                        portId = attrs.getValue("portid").orEmpty().trim().toIntOrNull() ?: -1
                        portProtocol = attrs.getValue("protocol").orEmpty().trim().lowercase(Locale.ROOT)
                        portState = ""
                        serviceName = ""
                        serviceProduct = ""
                        serviceVersion = ""
                    }
                }

                "state" -> if (inPort && !skipCurrentPort) {
                    portState = attrs.getValue("state").orEmpty().trim()
                }

                "service" -> if (inPort && !skipCurrentPort) {
                    serviceName = attrs.getValue("name").orEmpty().trim()
                    serviceProduct = attrs.getValue("product").orEmpty().trim()
                    serviceVersion = attrs.getValue("version").orEmpty().trim()
                }
            }
        }

        override fun endElement(uri: String?, localName: String?, qName: String?) {
            val tag = (qName ?: localName).orEmpty().lowercase(Locale.ROOT)
            when (tag) {
                "hostnames" -> inHostnames = false
                "ports" -> inPorts = false
                "port" -> {
                    if (inPort && !skipCurrentPort && portId in 1..65535) {
                        hostPorts.add(
                            NmapPortResult(
                                port = portId,
                                protocol = portProtocol.ifBlank { "tcp" },
                                state = portState.ifBlank { "unknown" },
                                serviceName = serviceName,
                                product = serviceProduct,
                                version = serviceVersion,
                            )
                        )
                    }
                    inPort = false
                    skipCurrentPort = false
                }

                "host" -> {
                    if (inHost && !skipCurrentHost && hostAddress.isNotEmpty()) {
                        hosts.add(
                            NmapHostResult(
                                address = hostAddress,
                                hostname = hostName,
                                status = hostStatus.ifBlank { "unknown" },
                                ports = hostPorts.toList(),
                            )
                        )
                    }
                    inHost = false
                    skipCurrentHost = false
                    inHostnames = false
                    inPorts = false
                    inPort = false
                }
            }
        }
    }
}

/**
 * Manages a symlink-safe, rootfs-confined temporary Nmap XML sidecar file under `<rootfs>/tmp/`
 * so Nmap retains its normal stdout for `Raw Output` and `Save Log` while producing structured XML.
 */
class NmapXmlSidecar private constructor(
    val effectiveArgv: List<String>,
    val hostXmlFile: File?,
    val guestXmlPath: String?,
) : Closeable {

    val isActive: Boolean
        get() = hostXmlFile != null

    /**
     * Parses the XML sidecar if present and unconditionally deletes the temp file in `finally`.
     */
    fun parseAndCleanup(): NmapScanSummary? {
        val file = hostXmlFile ?: return null
        return try {
            if (!Files.exists(file.toPath(), LinkOption.NOFOLLOW_LINKS)) {
                null
            } else {
                NmapXmlParser.parseFile(file)
            }
        } finally {
            cleanup()
        }
    }

    /**
     * Reads bounded XML bytes on [ioDispatcher], guarantees temp-file deletion under
     * `NonCancellable + ioDispatcher`, and executes XXE-hardened SAX parsing on [parseDispatcher].
     */
    suspend fun parseAndCleanupAsync(
        ioDispatcher: CoroutineDispatcher = Dispatchers.IO,
        parseDispatcher: CoroutineDispatcher = Dispatchers.Default,
    ): NmapScanSummary? {
        val file = hostXmlFile ?: return null
        val readOutcome = try {
            withContext(ioDispatcher) {
                if (!Files.exists(file.toPath(), LinkOption.NOFOLLOW_LINKS)) {
                    null
                } else {
                    NmapXmlParser.readValidatedFileBytes(file)
                }
            }
        } finally {
            withContext(NonCancellable + ioDispatcher) {
                cleanup()
            }
        } ?: return null

        return when (readOutcome) {
            is NmapXmlParser.FileReadOutcome.Error -> readOutcome.summary
            is NmapXmlParser.FileReadOutcome.Bytes ->
                NmapXmlParser.parseBytesAsync(readOutcome.bytes, dispatcher = parseDispatcher)
        }
    }

    /**
     * Unconditionally deletes the temporary sidecar XML file if present.
     */
    fun cleanup() {
        val file = hostXmlFile ?: return
        runCatching { Files.deleteIfExists(file.toPath()) }
    }

    override fun close() {
        cleanup()
    }

    companion object {
        private const val GUEST_TMP_DIR: String = "/tmp"
        private const val FILE_PREFIX: String = "pocketsec-nmap-"
        private const val FILE_SUFFIX: String = ".xml"

        fun hasXmlOrAllOutputFlag(argv: List<String>): Boolean {
            return argv.any { token ->
                token == "-oX" ||
                    token.startsWith("-oX") ||
                    token == "-oA" ||
                    token.startsWith("-oA")
            }
        }

        /**
         * Prepares `<rootfsDir>/tmp/pocketsec-nmap-<uuid>.xml` and appends `["-oX", "/tmp/..."]`
         * unless [argv] already contains `-oX` or `-oA`.
         */
        fun prepare(
            argv: List<String>,
            rootfsDir: File,
        ): NmapXmlSidecar {
            if (argv.isEmpty() || hasXmlOrAllOutputFlag(argv)) {
                return NmapXmlSidecar(
                    effectiveArgv = argv,
                    hostXmlFile = null,
                    guestXmlPath = null,
                )
            }

            val rootfsPath = rootfsDir.toPath()
            if (Files.isSymbolicLink(rootfsPath) || !rootfsDir.isDirectory) {
                throw SecurityException("Refusing to create Nmap XML sidecar: invalid rootfs directory '${rootfsDir.path}'.")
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

            val fileName = "$FILE_PREFIX${UUID.randomUUID()}$FILE_SUFFIX"
            val hostFile = File(canonicalTmp, fileName)
            val guestPath = "$GUEST_TMP_DIR/$fileName"

            if (Files.exists(hostFile.toPath(), LinkOption.NOFOLLOW_LINKS)) {
                Files.deleteIfExists(hostFile.toPath())
            }

            return NmapXmlSidecar(
                effectiveArgv = argv + listOf("-oX", guestPath),
                hostXmlFile = hostFile,
                guestXmlPath = guestPath,
            )
        }
    }
}

/**
 * Validated cross-tool prefill action generated from a discovered open Nmap port.
 */
data class PortHandoffTarget(
    val toolId: String,
    val label: String,
    val prefillValues: Map<String, String>,
)

/**
 * Pure, injection-safe planner mapping discovered open [NmapPortResult] rows to one-tap
 * cross-tool prefill targets (`ssh`, `nikto`, `ffuf`, `sslscan`, `netcat`, `searchsploit`).
 */
object PortHandoffPlanner {

    private const val MAX_SEARCHSPLOIT_QUERY_LENGTH: Int = 80
    private val HTTP_PORTS: Set<Int> = setOf(80, 443, 8080, 8443, 8000, 8008, 8888)
    private val TLS_PORTS: Set<Int> = setOf(443, 8443, 465, 993, 995, 636, 587)
    private val NON_WEB_TLS_PORTS: Set<Int> = setOf(465, 993, 995, 636, 587)
    private val SMB_PORTS: Set<Int> = setOf(445, 139)
    private val WHITESPACE_REGEX = Regex("\\s+")

    fun planHandoffs(
        host: NmapHostResult,
        port: NmapPortResult,
    ): List<PortHandoffTarget> {
        if (!port.isOpen || port.port !in 1..65535) {
            return emptyList()
        }
        val safeHost = resolveSafeHost(host) ?: return emptyList()
        val portStr = port.port.toString()
        val urlHost = if (safeHost.contains(':')) "[$safeHost]" else safeHost
        val serviceLower = port.serviceName.trim().lowercase(Locale.ROOT)
        val isUdp = port.protocol.equals("udp", ignoreCase = true)

        val targets = ArrayList<PortHandoffTarget>()

        // 1. SSH & SFTP handoffs
        if (!isUdp && (port.port == 22 || "ssh" in serviceLower)) {
            addValidatedTarget(
                targets = targets,
                toolId = "ssh",
                label = "Open in SSH",
                prefillValues = mapOf(
                    "target" to safeHost,
                    "port" to portStr,
                ),
            )
            addValidatedTarget(
                targets = targets,
                toolId = "sftp",
                label = "SFTP",
                prefillValues = mapOf(
                    "host" to safeHost,
                    "port" to portStr,
                ),
            )
        }

        // 2. Web (HTTP/HTTPS) & TLS handoffs
        val isTls = port.port in TLS_PORTS ||
            "https" in serviceLower ||
            "ssl" in serviceLower ||
            "tls" in serviceLower
        val isWeb = !isUdp && (
            port.port in HTTP_PORTS ||
                "http" in serviceLower ||
                (("ssl" in serviceLower || "tls" in serviceLower) && port.port !in NON_WEB_TLS_PORTS)
            )

        if (isWeb) {
            val scheme = if (isTls) "https" else "http"
            val omitPort = (!isTls && port.port == 80) || (isTls && port.port == 443)
            val baseUrl = if (omitPort) {
                "$scheme://$urlHost"
            } else {
                "$scheme://$urlHost:$portStr"
            }

            addValidatedTarget(
                targets = targets,
                toolId = "nikto",
                label = "Scan with Nikto",
                prefillValues = mapOf(
                    "target" to safeHost,
                    "port" to portStr,
                    "force_ssl" to isTls.toString(),
                ),
            )

            addValidatedTarget(
                targets = targets,
                toolId = "ffuf",
                label = "Fuzz with ffuf",
                prefillValues = mapOf(
                    "url" to "$baseUrl/FUZZ",
                ),
            )

            addValidatedTarget(
                targets = targets,
                toolId = "nuclei",
                label = "Scan with Nuclei",
                prefillValues = mapOf(
                    "target_url" to baseUrl,
                ),
            )
        }

        if (!isUdp && isTls) {
            addValidatedTarget(
                targets = targets,
                toolId = "sslscan",
                label = "Audit TLS (sslscan)",
                prefillValues = mapOf(
                    "target" to "$urlHost:$portStr",
                ),
            )
        }

        // 2b. MariaDB / MySQL handoff
        if (!isUdp && (port.port == 3306 || "mysql" in serviceLower || "mariadb" in serviceLower)) {
            addValidatedTarget(
                targets = targets,
                toolId = "mariadb",
                label = "MariaDB",
                prefillValues = mapOf(
                    "host" to safeHost,
                    "port" to portStr,
                ),
            )
        }

        // 2b2. PostgreSQL (psql) handoff
        if (!isUdp && (port.port == 5432 || "postgresql" in serviceLower || "postgres" in serviceLower)) {
            addValidatedTarget(
                targets = targets,
                toolId = "psql",
                label = "PostgreSQL (psql)",
                prefillValues = mapOf(
                    "host" to safeHost,
                    "port" to portStr,
                ),
            )
        }

        // 2b3. Redis CLI handoff
        if (!isUdp && (port.port == 6379 || "redis" in serviceLower)) {
            addValidatedTarget(
                targets = targets,
                toolId = "redis-cli",
                label = "Redis CLI",
                prefillValues = mapOf(
                    "host" to safeHost,
                    "port" to portStr,
                ),
            )
        }

        // 2c. SMB / NetBIOS handoff
        if (!isUdp && (
                port.port in SMB_PORTS ||
                    "microsoft-ds" in serviceLower ||
                    "smb" in serviceLower ||
                    "netbios-ssn" in serviceLower
                )
        ) {
            addValidatedTarget(
                targets = targets,
                toolId = "smbclient",
                label = "SMB Client",
                prefillValues = mapOf(
                    "list_host" to safeHost,
                    "port" to portStr,
                ),
            )
        }

        // 3. Netcat handoff for any open TCP or UDP port
        val ncValues = linkedMapOf(
            "target" to safeHost,
            "port" to portStr,
        )
        if (isUdp) {
            ncValues["udp_mode"] = "true"
        }
        addValidatedTarget(
            targets = targets,
            toolId = "netcat",
            label = "Connect with Netcat",
            prefillValues = ncValues.toMap(),
        )

        // 4. SearchSploit handoff when a service product banner was identified
        val cleanQuery = sanitizeSearchSploitQuery(port.product, port.version)
        if (cleanQuery != null) {
            addValidatedTarget(
                targets = targets,
                toolId = "searchsploit",
                label = "Search Exploits",
                prefillValues = mapOf(
                    "query" to cleanQuery,
                ),
            )
        }

        return targets.toList()
    }

    internal fun sanitizeSearchSploitQuery(product: String, version: String): String? {
        if (product.isBlank()) return null
        val combined = "$product $version".trim()
        val filtered = buildString(combined.length) {
            for (ch in combined) {
                if (ch.isLetterOrDigit() || ch == ' ' || ch == '.' || ch == '_' || ch == '-') {
                    append(ch)
                } else {
                    append(' ')
                }
            }
        }
        val collapsed = WHITESPACE_REGEX.replace(filtered, " ")
            .trim()
            .trimStart { it == '-' || it.isWhitespace() }
            .take(MAX_SEARCHSPLOIT_QUERY_LENGTH)
            .trimEnd()

        if (collapsed.isEmpty()) return null
        return when (val result = InputValidator.validate(collapsed, InputFormat.GENERIC, allowLeadingDash = false)) {
            is ValidationResult.Valid -> result.value
            is ValidationResult.Invalid -> null
        }
    }

    private fun resolveSafeHost(host: NmapHostResult): String? {
        val candidates = listOfNotNull(
            host.address.trim().takeIf { it.isNotEmpty() },
            host.hostname?.trim()?.takeIf { it.isNotEmpty() },
        )
        for (candidate in candidates) {
            if (candidate.contains('/')) continue
            val validated = InputValidator.validate(candidate, InputFormat.IP_OR_HOST, allowLeadingDash = false)
            if (validated is ValidationResult.Valid) {
                return validated.value
            }
        }
        return null
    }

    private fun addValidatedTarget(
        targets: MutableList<PortHandoffTarget>,
        toolId: String,
        label: String,
        prefillValues: Map<String, String>,
    ) {
        for ((key, value) in prefillValues) {
            val allowAmpersand = key == "url"
            if (InputValidator.containsForbiddenCharacters(value, allowAmpersand = allowAmpersand)) {
                return
            }
            if (value.trimStart().startsWith("-")) {
                return
            }
        }
        targets.add(
            PortHandoffTarget(
                toolId = toolId,
                label = label,
                prefillValues = prefillValues,
            )
        )
    }
}
