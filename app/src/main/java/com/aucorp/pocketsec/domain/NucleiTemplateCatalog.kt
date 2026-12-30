package com.aucorp.pocketsec.domain

import java.io.File
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.util.Locale
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/**
 * Immutable metadata for an installed `nuclei-templates` category directory confined inside the
 * Alpine rootfs under `/usr/share/nuclei-templates`.
 */
data class NucleiTemplateCategory(
    val id: String,
    val label: String,
    val relativePath: String,
    val guestPath: String,
)

/**
 * Pure-JVM, symlink-safe discovery of installed `nuclei-templates` subdirectories inside the
 * Alpine rootfs.
 *
 * Uses O(1) directory-existence and first-entry probes (`Files.list(...).use { it.findFirst() }`)
 * so large template packs (~9,000+ YAML files) are never walked during discovery.
 */
object NucleiTemplateCatalog {

    const val ROOT_RELATIVE_DIR: String = "usr/share/nuclei-templates"
    const val MAX_FALLBACK_CATEGORIES: Int = 12

    /**
     * Curated category order aligned verbatim with upstream `projectdiscovery/nuclei-templates`
     * `v10.5.5` directory layout.
     */
    val CURATED_CATEGORIES: List<NucleiTemplateCategory> = listOf(
        NucleiTemplateCategory(
            id = "technologies",
            label = "Technologies",
            relativePath = "http/technologies",
            guestPath = "/usr/share/nuclei-templates/http/technologies",
        ),
        NucleiTemplateCategory(
            id = "misconfiguration",
            label = "Misconfig",
            relativePath = "http/misconfiguration",
            guestPath = "/usr/share/nuclei-templates/http/misconfiguration",
        ),
        NucleiTemplateCategory(
            id = "exposures",
            label = "Exposures",
            relativePath = "http/exposures",
            guestPath = "/usr/share/nuclei-templates/http/exposures",
        ),
        NucleiTemplateCategory(
            id = "cves",
            label = "CVEs",
            relativePath = "http/cves",
            guestPath = "/usr/share/nuclei-templates/http/cves",
        ),
        NucleiTemplateCategory(
            id = "ssl",
            label = "SSL",
            relativePath = "ssl",
            guestPath = "/usr/share/nuclei-templates/ssl",
        ),
        NucleiTemplateCategory(
            id = "dns",
            label = "DNS",
            relativePath = "dns",
            guestPath = "/usr/share/nuclei-templates/dns",
        ),
        NucleiTemplateCategory(
            id = "network",
            label = "Network",
            relativePath = "network",
            guestPath = "/usr/share/nuclei-templates/network",
        ),
    )

    private val ROOT_SEGMENTS: List<String> = listOf("usr", "share", "nuclei-templates")
    private val DISALLOWED_FALLBACK_DIRS: Set<String> = setOf(
        "code",
        "headless",
        "javascript",
        "file",
        "helpers",
        "profiles",
    )
    private val SAFE_DIR_NAME_REGEX = Regex("^[a-zA-Z0-9._-]+$")

    /**
     * Runs [discoverInstalledCategories] on [ioDispatcher] (defaults to [Dispatchers.IO]).
     */
    suspend fun discoverInstalledCategoriesAsync(
        rootfsDir: File,
        ioDispatcher: CoroutineDispatcher = Dispatchers.IO,
    ): List<NucleiTemplateCategory> = withContext(ioDispatcher) {
        discoverInstalledCategories(rootfsDir)
    }

    /**
     * Discovers installed, non-empty, symlink-safe template category directories under
     * `<rootfsDir>/usr/share/nuclei-templates`.
     *
     * Returns curated categories in [CURATED_CATEGORIES] order when one or more are present;
     * otherwise falls back to safe direct subdirectories (capped at [MAX_FALLBACK_CATEGORIES]),
     * or a single `"all"` (`All Templates`) entry when only root-level files exist.
     */
    fun discoverInstalledCategories(rootfsDir: File): List<NucleiTemplateCategory> {
        if (!rootfsDir.exists() || !rootfsDir.isDirectory) return emptyList()
        val canonicalRootfs = runCatching { rootfsDir.canonicalFile }.getOrNull() ?: return emptyList()
        val templatesRoot = resolveConfinedDirectory(canonicalRootfs, ROOT_SEGMENTS) ?: return emptyList()

        val curated = ArrayList<NucleiTemplateCategory>(CURATED_CATEGORIES.size)
        for (category in CURATED_CATEGORIES) {
            val segments = category.relativePath.split('/').filter { it.isNotEmpty() }
            val candidate = resolveConfinedDirectory(templatesRoot, segments) ?: continue
            if (!isDirectoryNonEmpty(candidate.toPath())) continue
            if (runCatching { NucleiCommandPolicy.validateTemplatePath(category.guestPath) }.isFailure) continue
            curated.add(category)
        }
        if (curated.isNotEmpty()) {
            return curated.toList()
        }

        val fallback = discoverFallbackSubdirectories(templatesRoot)
        if (fallback.isNotEmpty()) {
            return fallback
        }

        if (hasSafeRegularFile(templatesRoot.toPath()) &&
            runCatching { NucleiCommandPolicy.validateTemplatePath(NucleiCommandPolicy.DEFAULT_TEMPLATES_DIR) }.isSuccess
        ) {
            return listOf(
                NucleiTemplateCategory(
                    id = "all",
                    label = "All Templates",
                    relativePath = "",
                    guestPath = NucleiCommandPolicy.DEFAULT_TEMPLATES_DIR,
                ),
            )
        }

        return emptyList()
    }

    private fun discoverFallbackSubdirectories(canonicalTemplatesRoot: File): List<NucleiTemplateCategory> {
        val childPaths = runCatching {
            Files.list(canonicalTemplatesRoot.toPath()).use { stream ->
                val collected = ArrayList<Path>()
                stream.forEach { collected.add(it) }
                collected.sortBy { it.fileName?.toString().orEmpty() }
                collected
            }
        }.getOrNull() ?: return emptyList()

        val results = ArrayList<NucleiTemplateCategory>(MAX_FALLBACK_CATEGORIES)
        val seenIds = HashSet<String>(MAX_FALLBACK_CATEGORIES)

        for (childPath in childPaths) {
            if (results.size >= MAX_FALLBACK_CATEGORIES) break
            val name = childPath.fileName?.toString() ?: continue
            if (name.startsWith(".")) continue
            val normalizedId = name.lowercase(Locale.ROOT)
            if (normalizedId in DISALLOWED_FALLBACK_DIRS) continue
            if (!SAFE_DIR_NAME_REGEX.matches(name)) continue
            if (Files.isSymbolicLink(childPath)) continue
            if (!Files.isDirectory(childPath, LinkOption.NOFOLLOW_LINKS)) continue

            val canonicalChild = runCatching { childPath.toFile().canonicalFile }.getOrNull() ?: continue
            if (!isStrictlyInside(canonicalChild, canonicalTemplatesRoot)) continue
            if (!isDirectoryNonEmpty(canonicalChild.toPath())) continue

            val guestPath = "${NucleiCommandPolicy.DEFAULT_TEMPLATES_DIR}/$name"
            if (runCatching { NucleiCommandPolicy.validateTemplatePath(guestPath) }.isFailure) continue
            if (!seenIds.add(normalizedId)) continue

            results.add(
                NucleiTemplateCategory(
                    id = normalizedId,
                    label = formatFallbackLabel(name),
                    relativePath = name,
                    guestPath = guestPath,
                ),
            )
        }

        return results.toList()
    }

    private fun resolveConfinedDirectory(canonicalBase: File, segments: List<String>): File? {
        if (segments.isEmpty()) return null
        var current = canonicalBase
        for (segment in segments) {
            if (segment.isEmpty() || segment == "." || segment == "..") return null
            current = File(current, segment)
            val path = current.toPath()
            if (Files.isSymbolicLink(path)) return null
            if (!Files.isDirectory(path, LinkOption.NOFOLLOW_LINKS)) return null
        }
        val canonicalTarget = runCatching { current.canonicalFile }.getOrNull() ?: return null
        if (!isStrictlyInside(canonicalTarget, canonicalBase)) return null
        return canonicalTarget
    }

    private fun isStrictlyInside(candidate: File, boundary: File): Boolean {
        val boundaryPath = boundary.path
        val prefix = if (boundaryPath.endsWith(File.separator)) boundaryPath else boundaryPath + File.separator
        return candidate.path.startsWith(prefix)
    }

    private fun isDirectoryNonEmpty(dir: Path): Boolean {
        return runCatching {
            Files.list(dir).use { stream -> stream.findFirst().isPresent }
        }.getOrDefault(false)
    }

    private fun hasSafeRegularFile(dir: Path): Boolean {
        return runCatching {
            Files.list(dir).use { stream ->
                stream.anyMatch { entry ->
                    val name = entry.fileName?.toString() ?: return@anyMatch false
                    !name.startsWith(".") &&
                        !Files.isSymbolicLink(entry) &&
                        Files.isRegularFile(entry, LinkOption.NOFOLLOW_LINKS)
                }
            }
        }.getOrDefault(false)
    }

    private fun formatFallbackLabel(name: String): String {
        if (name.length <= 3 && name.all { it.isLetterOrDigit() }) {
            return name.uppercase(Locale.ROOT)
        }
        val parts = name.split('_', '-', '.').filter { it.isNotEmpty() }
        if (parts.isEmpty()) return name
        return parts.joinToString(" ") { part ->
            part.lowercase(Locale.ROOT).replaceFirstChar { ch -> ch.titlecase(Locale.ROOT) }
        }
    }
}
