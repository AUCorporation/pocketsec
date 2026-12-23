package com.aucorp.pocketsec

import com.aucorp.pocketsec.core.ExecutionConfig
import com.aucorp.pocketsec.core.ExecutionMode
import com.aucorp.pocketsec.data.CatalogConstants
import com.aucorp.pocketsec.domain.ModuleCategory
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Test

class Phase1SkeletonTest {

    @Test
    fun executionModeContainsProotAndRoot() {
        assertEquals(
            listOf(ExecutionMode.PROOT, ExecutionMode.ROOT),
            ExecutionMode.entries
        )
    }

    @Test
    fun executionConfigDefaultsToProotInRootWorkingDirectory() {
        val config = ExecutionConfig()
        assertEquals(ExecutionMode.PROOT, config.mode)
        assertEquals(ExecutionConfig.DEFAULT_WORKING_DIRECTORY, config.workingDirectory)
        assertNull(config.rootfsPath)
    }

    @Test
    fun executionConfigRejectsUnsafeWorkingDirectory() {
        assertThrows(IllegalArgumentException::class.java) {
            ExecutionConfig(workingDirectory = "   ")
        }
        assertThrows(IllegalArgumentException::class.java) {
            ExecutionConfig(workingDirectory = "relative/path")
        }
        assertThrows(IllegalArgumentException::class.java) {
            ExecutionConfig(workingDirectory = "/root/../etc")
        }
        assertThrows(IllegalArgumentException::class.java) {
            ExecutionConfig(workingDirectory = "/root\u0000")
        }
        assertThrows(IllegalArgumentException::class.java) {
            ExecutionConfig(workingDirectory = "/root\n/tmp")
        }
        assertThrows(IllegalArgumentException::class.java) {
            ExecutionConfig(workingDirectory = "/root\u001Fdir")
        }
    }

    @Test
    fun executionConfigValidatesRootfsPathWhenProvided() {
        val valid = ExecutionConfig(rootfsPath = "/data/user/0/com.aucorp.pocketsec/files/rootfs")
        assertEquals("/data/user/0/com.aucorp.pocketsec/files/rootfs", valid.rootfsPath)

        val invalidPaths = listOf(
            "",
            "   ",
            "relative/rootfs",
            "/data/rootfs/../etc",
            "/data/rootfs\u0000",
            "/data/rootfs\n/evil",
            "/data/rootfs\u007F",
        )
        for (path in invalidPaths) {
            assertThrows(IllegalArgumentException::class.java) {
                ExecutionConfig(rootfsPath = path)
            }
        }
    }

    @Test
    fun moduleCategoryMatchesSchemaEnumKeys() {
        val expectedSchemaKeys = listOf(
            "network",
            "web",
            "database",
            "password",
            "forensics",
            "wordlist",
        )
        assertEquals(expectedSchemaKeys, ModuleCategory.entries.map { it.schemaKey })

        for (category in ModuleCategory.entries) {
            assertEquals(category, ModuleCategory.fromSchemaKey(category.schemaKey))
        }
        assertNull(ModuleCategory.fromSchemaKey("unknown"))
    }

    @Test
    fun catalogConstantsMatchAssetLayout() {
        assertEquals("catalog/", CatalogConstants.CATALOG_DIR)
        assertEquals("catalog/index.json", CatalogConstants.CATALOG_INDEX_PATH)
        assertEquals("guides/", CatalogConstants.GUIDES_DIR)
    }
}
