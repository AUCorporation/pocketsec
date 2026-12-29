package com.aucorp.pocketsec.ui.screens.detail

import com.aucorp.pocketsec.core.explorer.Radare2DisassemblyResult
import com.aucorp.pocketsec.core.explorer.Radare2ExplorerState
import com.aucorp.pocketsec.core.explorer.Radare2ExplorerTab
import com.aucorp.pocketsec.core.explorer.Radare2FunctionEntry
import com.aucorp.pocketsec.core.explorer.Radare2SectionEntry
import com.aucorp.pocketsec.core.explorer.Radare2SectionsResult
import com.aucorp.pocketsec.core.explorer.Radare2StringEntry
import com.aucorp.pocketsec.data.AssetReader
import com.aucorp.pocketsec.data.CatalogRepository
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class Radare2ExplorerUiPolicyTest {

    private val repository = CatalogRepository(FileAssetReader(resolveAssetsDir()))

    @Test
    fun outputModeSelectorEnabledForRadare2BinaryJson() {
        val radare2 = repository.loadManifest("radare2")
        assertTrue(VisualExplorerUiPolicy.shouldShowOutputModeSelector(radare2))
        assertEquals(OutputViewMode.EXPLORER, VisualExplorerUiPolicy.defaultOutputViewMode(radare2))
        assertTrue(VisualExplorerUiPolicy.canSaveLog(OutputViewMode.EXPLORER, rawLinesCount = 3))
        assertTrue(VisualExplorerUiPolicy.canSaveLog(OutputViewMode.RAW_OUTPUT, rawLinesCount = 3))
    }

    @Test
    fun canRunInspectorActionEnforcesInstallBusyRunInteractiveAndTargetLocks() {
        assertTrue(
            Radare2ExplorerUiPolicy.canRunInspectorAction(
                isInstalled = true,
                isBusy = false,
                isAnyRunActive = false,
                isInteractiveMode = false,
                hasTargetPath = true,
            )
        )
        assertFalse(
            Radare2ExplorerUiPolicy.canRunInspectorAction(
                isInstalled = false,
                isBusy = false,
                isAnyRunActive = false,
                isInteractiveMode = false,
                hasTargetPath = true,
            )
        )
        assertFalse(
            Radare2ExplorerUiPolicy.canRunInspectorAction(
                isInstalled = true,
                isBusy = true,
                isAnyRunActive = false,
                isInteractiveMode = false,
                hasTargetPath = true,
            )
        )
        assertFalse(
            Radare2ExplorerUiPolicy.canRunInspectorAction(
                isInstalled = true,
                isBusy = false,
                isAnyRunActive = true,
                isInteractiveMode = false,
                hasTargetPath = true,
            )
        )
        assertFalse(
            Radare2ExplorerUiPolicy.canRunInspectorAction(
                isInstalled = true,
                isBusy = false,
                isAnyRunActive = false,
                isInteractiveMode = true,
                hasTargetPath = true,
            )
        )
        assertFalse(
            Radare2ExplorerUiPolicy.canRunInspectorAction(
                isInstalled = true,
                isBusy = false,
                isAnyRunActive = false,
                isInteractiveMode = false,
                hasTargetPath = false,
            )
        )
    }

    @Test
    fun resolveNextStateForTargetClearsStaleResultsWhenBinaryChanges() {
        val loaded = Radare2ExplorerState(
            targetBinaryPath = "/work/a.elf",
            activeTab = Radare2ExplorerTab.FUNCTIONS,
            sections = Radare2SectionsResult(
                entries = listOf(Radare2SectionEntry(".text", 0x1000L, 64L, "r-x"))
            ),
            selectedFunction = Radare2FunctionEntry("sym.main", 0x1000L, 32L, 1, 1),
        )

        // Same path preserves state
        val same = Radare2ExplorerUiPolicy.resolveNextStateForTarget(loaded, " /work/a.elf ")
        assertEquals(loaded, same)

        // Different path clears cached sections/functions/disassembly while keeping active tab
        val changed = Radare2ExplorerUiPolicy.resolveNextStateForTarget(loaded, "/work/b.elf")
        assertEquals("/work/b.elf", changed.targetBinaryPath)
        assertEquals(Radare2ExplorerTab.FUNCTIONS, changed.activeTab)
        assertNull(changed.sections)
        assertNull(changed.selectedFunction)
    }

    @Test
    fun filterHelpersAndLinearFallbackPolicyWorkDeterministically() {
        val sections = listOf(
            Radare2SectionEntry(".text", 0x1000L, 128L, "r-x"),
            Radare2SectionEntry(".data", 0x2000L, 64L, "rw-"),
        )
        assertEquals(listOf(".text"), Radare2ExplorerUiPolicy.filterSections(sections, "r-x").map { it.name })

        val strings = listOf(
            Radare2StringEntry(0x3000L, ".rodata", "ascii", "FLAG{test}"),
            Radare2StringEntry(0x3020L, ".rodata", "ascii", "hello"),
        )
        assertEquals(listOf("FLAG{test}"), Radare2ExplorerUiPolicy.filterStrings(strings, "flag").map { it.value })

        val fns = listOf(
            Radare2FunctionEntry("sym.main", 0x1040L, 48L, 1, 1),
            Radare2FunctionEntry("entry0", 0x1000L, 32L, 1, 1),
        )
        assertEquals(listOf("sym.main"), Radare2ExplorerUiPolicy.filterFunctions(fns, "1040").map { it.name })

        assertTrue(
            Radare2ExplorerUiPolicy.shouldFallbackToLinearDisasm(
                Radare2DisassemblyResult("sym.main", "0x1040", emptyList(), false)
            )
        )
        assertFalse(
            Radare2ExplorerUiPolicy.shouldFallbackToLinearDisasm(
                Radare2DisassemblyResult("sym.main", "0x1040", listOf("0x1040 nop"), false)
            )
        )
    }

    private fun resolveAssetsDir(): File {
        val candidates = listOf(
            File("src/main/assets"),
            File("app/src/main/assets"),
        )
        return candidates.firstOrNull(File::isDirectory)
            ?: error("Could not locate app/src/main/assets from ${File(".").absolutePath}")
    }

    private class FileAssetReader(private val root: File) : AssetReader {
        override fun readText(assetPath: String): String =
            File(root, assetPath).readText(Charsets.UTF_8)
    }
}
