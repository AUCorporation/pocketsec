package com.aucorp.pocketsec

import android.content.Context
import com.aucorp.pocketsec.core.ExecutionConfig
import com.aucorp.pocketsec.core.ExecutionMode
import com.aucorp.pocketsec.core.bootstrap.AlpineBootstrapManager
import com.aucorp.pocketsec.core.bootstrap.AlpineReleaseCatalog
import com.aucorp.pocketsec.core.bootstrap.HttpUrlConnectionDownloader
import com.aucorp.pocketsec.core.bootstrap.HttpsDownloader
import com.aucorp.pocketsec.core.device.DeviceInspector
import com.aucorp.pocketsec.core.device.DeviceProfile
import com.aucorp.pocketsec.core.execution.ExecutionBackend
import com.aucorp.pocketsec.core.execution.ExecutionEvent
import com.aucorp.pocketsec.core.execution.OutputArchiver
import com.aucorp.pocketsec.core.execution.ProcessInvocation
import com.aucorp.pocketsec.core.execution.ProcessRunner
import com.aucorp.pocketsec.core.execution.ProotExecutionBackend
import com.aucorp.pocketsec.core.execution.RingBufferLogStore
import com.aucorp.pocketsec.core.execution.RootChrootExecutionBackend
import com.aucorp.pocketsec.data.AndroidAssetReader
import com.aucorp.pocketsec.data.CatalogRepository
import com.aucorp.pocketsec.data.packages.InstalledModulesStore
import com.aucorp.pocketsec.data.packages.ModulePackageManager
import com.aucorp.pocketsec.data.settings.SettingsRepository
import com.aucorp.pocketsec.data.settings.SharedPreferencesSettingsRepository
import com.aucorp.pocketsec.domain.SafeCommandBuilder
import kotlinx.coroutines.flow.Flow
import java.io.File

/**
 * Lightweight manual dependency container (no Hilt/Dagger or reflection) initialized once in [PocketSecApp].
 */
class AppContainer(appContext: Context) {

    private val context: Context = appContext.applicationContext

    val rootfsDir: File = File(context.filesDir, AlpineBootstrapManager.ROOTFS_DIR_NAME)

    val logsDir: File = File(context.filesDir, "logs")

    /**
     * Passively inspected once at startup (never invokes `su`).
     */
    val deviceProfile: DeviceProfile = DeviceInspector.inspect(context)

    val settingsRepository: SettingsRepository = SharedPreferencesSettingsRepository(context)

    val catalogRepository: CatalogRepository = CatalogRepository(AndroidAssetReader(context))

    val safeCommandBuilder: SafeCommandBuilder = SafeCommandBuilder

    val downloader: HttpsDownloader = HttpUrlConnectionDownloader()

    val alpineBootstrapManager: AlpineBootstrapManager = AlpineBootstrapManager(
        filesDir = context.filesDir,
        downloader = downloader,
    )

    val processRunner: ProcessRunner = ProcessRunner()

    val prootBackend: ProotExecutionBackend = ProotExecutionBackend(
        nativeLibraryDir = File(context.applicationInfo.nativeLibraryDir),
        cacheDir = context.cacheDir,
        defaultRootfsDir = rootfsDir,
        processRunner = processRunner,
    )

    val rootBackend: RootChrootExecutionBackend = RootChrootExecutionBackend(
        isRootModeEnabled = { settingsRepository.settings.value.executionMode == ExecutionMode.ROOT },
        suBinaryPath = { deviceProfile.suBinaryPath },
        defaultRootfsDir = rootfsDir,
        processRunner = processRunner,
    )

    /**
     * Returns [rootBackend] only when the user explicitly enabled [ExecutionMode.ROOT],
     * otherwise returns the default non-root [prootBackend].
     */
    fun activeBackend(): ExecutionBackend {
        return if (settingsRepository.settings.value.executionMode == ExecutionMode.ROOT) {
            rootBackend
        } else {
            prootBackend
        }
    }

    val installedModulesStore: InstalledModulesStore = InstalledModulesStore(
        storeFile = File(context.filesDir, InstalledModulesStore.DEFAULT_FILE_NAME),
    )

    private val dynamicExecutionBackend: ExecutionBackend = object : ExecutionBackend {
        override val mode: ExecutionMode
            get() = activeBackend().mode

        override fun isAvailable(): Boolean = activeBackend().isAvailable()

        override fun buildInvocation(
            command: List<String>,
            config: ExecutionConfig,
        ): ProcessInvocation = activeBackend().buildInvocation(command, config)

        override fun execute(
            command: List<String>,
            config: ExecutionConfig,
            logStore: RingBufferLogStore?,
        ): Flow<ExecutionEvent> = activeBackend().execute(command, config, logStore)

        override fun cancelAll() {
            prootBackend.cancelAll()
            rootBackend.cancelAll()
        }
    }

    val modulePackageManager: ModulePackageManager = ModulePackageManager(
        rootfsDir = rootfsDir,
        cacheDir = context.cacheDir,
        executionBackend = dynamicExecutionBackend,
        downloader = downloader,
        installedStore = installedModulesStore,
        deviceAbi = deviceProfile.preferredAbi ?: AlpineReleaseCatalog.ARM64_V8A.androidAbi,
    )

    val outputArchiver: OutputArchiver = OutputArchiver(logsDir)
}
