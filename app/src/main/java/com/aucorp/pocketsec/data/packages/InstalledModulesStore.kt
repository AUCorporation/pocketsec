package com.aucorp.pocketsec.data.packages

import com.aucorp.pocketsec.domain.model.InstallSource
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import java.io.File
import java.io.IOException
import java.nio.file.AtomicMoveNotSupportedException
import java.nio.file.Files
import java.nio.file.StandardCopyOption

/**
 * Persisted metadata for an installed PocketSec module.
 */
@Serializable
data class InstalledModuleRecord(
    @SerialName("module_id")
    val moduleId: String,
    @SerialName("install_source")
    val installSource: InstallSource,
    @SerialName("installed_paths")
    val installedPaths: List<String> = emptyList(),
    @SerialName("installed_at_epoch_ms")
    val installedAtEpochMs: Long,
)

@Serializable
internal data class InstalledModulesSnapshot(
    val version: Int = 1,
    val modules: Map<String, InstalledModuleRecord> = emptyMap(),
)

/**
 * Thread-safe JSON store persisting installed module records in app-private storage.
 */
class InstalledModulesStore(
    private val storeFile: File,
    private val json: Json = DefaultJson,
) {
    private val lock = Any()

    fun getAll(): Map<String, InstalledModuleRecord> = synchronized(lock) {
        readSnapshotLocked().modules
    }

    fun get(moduleId: String): InstalledModuleRecord? = synchronized(lock) {
        readSnapshotLocked().modules[moduleId]
    }

    fun isInstalled(moduleId: String): Boolean = synchronized(lock) {
        moduleId in readSnapshotLocked().modules
    }

    fun put(record: InstalledModuleRecord) {
        synchronized(lock) {
            val current = readSnapshotLocked()
            val updated = current.copy(
                modules = current.modules + (record.moduleId to record),
            )
            writeSnapshotLocked(updated)
        }
    }

    fun remove(moduleId: String): InstalledModuleRecord? = synchronized(lock) {
        val current = readSnapshotLocked()
        val removed = current.modules[moduleId] ?: return null
        val updated = current.copy(
            modules = current.modules - moduleId,
        )
        writeSnapshotLocked(updated)
        removed
    }

    fun clear() {
        synchronized(lock) {
            writeSnapshotLocked(InstalledModulesSnapshot())
        }
    }

    private fun readSnapshotLocked(): InstalledModulesSnapshot {
        if (!storeFile.isFile) return InstalledModulesSnapshot()
        val text = storeFile.readText(Charsets.UTF_8)
        if (text.isBlank()) return InstalledModulesSnapshot()
        return json.decodeFromString(InstalledModulesSnapshot.serializer(), text)
    }

    private fun writeSnapshotLocked(snapshot: InstalledModulesSnapshot) {
        val parent = storeFile.absoluteFile.parentFile
            ?: throw IOException("Store file has no parent directory: ${storeFile.path}")
        if (!parent.exists() && !parent.mkdirs()) {
            throw IOException("Failed to create store directory: ${parent.path}")
        }

        val tempFile = File(parent, "${storeFile.name}.tmp")
        val encoded = json.encodeToString(InstalledModulesSnapshot.serializer(), snapshot)
        tempFile.writeText(encoded, Charsets.UTF_8)

        try {
            Files.move(
                tempFile.toPath(),
                storeFile.toPath(),
                StandardCopyOption.REPLACE_EXISTING,
                StandardCopyOption.ATOMIC_MOVE,
            )
        } catch (_: AtomicMoveNotSupportedException) {
            Files.move(
                tempFile.toPath(),
                storeFile.toPath(),
                StandardCopyOption.REPLACE_EXISTING,
            )
        }
    }

    companion object {
        const val DEFAULT_FILE_NAME: String = "installed_modules.json"

        val DefaultJson: Json = Json {
            ignoreUnknownKeys = true
            prettyPrint = true
            encodeDefaults = true
        }
    }
}
