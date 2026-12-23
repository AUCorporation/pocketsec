package com.aucorp.pocketsec.data

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class ThirdPartyLicensesTest {

    @Test
    fun bundledThirdPartyLicensesExistContainRequiredComplianceNoticesAndMatchRootDoc() {
        val repoRoot = resolveRepoRoot()
        val assetsDir = File(repoRoot, "app/src/main/assets")
        val assetLicensesFile = File(assetsDir, CatalogConstants.THIRD_PARTY_LICENSES_PATH)
        val rootLicensesFile = File(repoRoot, "THIRD_PARTY_LICENSES.md")

        assertTrue(
            "Bundled asset ${assetLicensesFile.path} must exist",
            assetLicensesFile.isFile,
        )
        assertTrue(
            "Root license notice ${rootLicensesFile.path} must exist",
            rootLicensesFile.isFile,
        )

        val repository = CatalogRepository(
            assetReader = object : AssetReader {
                override fun readText(assetPath: String): String {
                    return File(assetsDir, assetPath).readText(Charsets.UTF_8)
                }
            }
        )

        val bundledContent = repository.loadThirdPartyLicenses()
        assertTrue("Bundled third_party_licenses.md must not be blank", bundledContent.isNotBlank())

        val requiredTokens = listOf(
            "PRoot",
            "talloc",
            "libandroid-shmem",
            "GPL",
            "LGPL",
            "BSD",
        )
        for (token in requiredTokens) {
            assertTrue(
                "Bundled third_party_licenses.md must contain required notice token '$token'",
                bundledContent.contains(token),
            )
        }

        assertArrayEquals(
            "Root THIRD_PARTY_LICENSES.md and bundled asset must stay byte-for-byte identical",
            rootLicensesFile.readBytes(),
            assetLicensesFile.readBytes(),
        )
        assertEquals(
            "CatalogRepository.loadThirdPartyLicenses() output must match root THIRD_PARTY_LICENSES.md",
            rootLicensesFile.readText(Charsets.UTF_8),
            bundledContent,
        )
    }

    private companion object {
        fun resolveRepoRoot(): File {
            val cwd = File(".").canonicalFile
            val candidates = listOfNotNull(cwd, cwd.parentFile)
            return candidates.firstOrNull { dir ->
                File(dir, "app/src/main/assets").isDirectory &&
                    File(dir, "settings.gradle.kts").isFile
            } ?: error("Unable to locate PocketSec repository root from ${cwd.absolutePath}")
        }
    }
}
