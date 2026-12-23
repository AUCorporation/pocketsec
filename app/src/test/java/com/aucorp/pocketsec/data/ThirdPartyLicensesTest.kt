package com.aucorp.pocketsec.data

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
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

    @Test
    fun bundledVerbatimLicenseTextsExistMatchRootDocsAndContainExpectedHeaders() {
        val repoRoot = resolveRepoRoot()
        val assetsDir = File(repoRoot, "app/src/main/assets")
        val repository = CatalogRepository(
            assetReader = object : AssetReader {
                override fun readText(assetPath: String): String {
                    return File(assetsDir, assetPath).readText(Charsets.UTF_8)
                }
            }
        )

        val expectedHeaders = mapOf(
            "GPL-2.0.txt" to listOf("GNU GENERAL PUBLIC LICENSE", "Version 2, June 1991"),
            "LGPL-3.0.txt" to listOf("GNU LESSER GENERAL PUBLIC LICENSE", "Version 3, 29 June 2007"),
            "GPL-3.0.txt" to listOf("GNU GENERAL PUBLIC LICENSE", "Version 3, 29 June 2007"),
            "Apache-2.0.txt" to listOf("Apache License", "Version 2.0, January 2004"),
        )

        assertEquals(expectedHeaders.keys, CatalogConstants.BUNDLED_LICENSE_FILES.toSet())

        for (fileName in CatalogConstants.BUNDLED_LICENSE_FILES) {
            val assetFile = File(assetsDir, "${CatalogConstants.LICENSES_DIR}$fileName")
            val rootFile = File(repoRoot, "licenses/$fileName")

            assertTrue("Bundled license asset ${assetFile.path} must exist", assetFile.isFile)
            assertTrue("Root license file ${rootFile.path} must exist", rootFile.isFile)

            val content = repository.loadBundledLicenseText(fileName)
            assertTrue("Bundled license '$fileName' must not be blank", content.isNotBlank())

            for (headerToken in expectedHeaders.getValue(fileName)) {
                assertTrue(
                    "Bundled license '$fileName' must contain header '$headerToken'",
                    content.contains(headerToken),
                )
            }

            assertArrayEquals(
                "Root licenses/$fileName and bundled asset must stay byte-for-byte identical",
                rootFile.readBytes(),
                assetFile.readBytes(),
            )
            assertEquals(
                "CatalogRepository.loadBundledLicenseText('$fileName') must match root licenses/$fileName",
                rootFile.readText(Charsets.UTF_8),
                content,
            )
        }
    }

    @Test
    fun loadBundledLicenseTextRejectsPathTraversalAndUnknownFiles() {
        val repoRoot = resolveRepoRoot()
        val assetsDir = File(repoRoot, "app/src/main/assets")
        val repository = CatalogRepository(
            assetReader = object : AssetReader {
                override fun readText(assetPath: String): String {
                    return File(assetsDir, assetPath).readText(Charsets.UTF_8)
                }
            }
        )

        val disallowedNames = listOf(
            "../catalog/index.json",
            "third_party_licenses.md",
            "MIT.txt",
            "",
            "GPL-2.0.txt\u0000",
        )
        for (badName in disallowedNames) {
            assertThrows(
                "Expected disallowed license file '$badName' to be rejected",
                IllegalArgumentException::class.java,
            ) {
                repository.loadBundledLicenseText(badName)
            }
        }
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
