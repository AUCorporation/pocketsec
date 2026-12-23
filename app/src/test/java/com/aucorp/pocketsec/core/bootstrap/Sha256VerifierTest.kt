package com.aucorp.pocketsec.core.bootstrap

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.ByteArrayInputStream

class Sha256VerifierTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    // Official SHA-256 of UTF-8 string "pocketsec-test-payload"
    private val samplePayload = "pocketsec-test-payload"
    private val expectedLowerHash =
        "85a70e9d49ea99534a5a4a94439858fcba9469cc4719d29c5f780583616fa394"

    @Test
    fun computesAndVerifiesLowercaseAndUppercaseSha256() {
        val file = tempFolder.newFile("artifact.bin")
        file.writeText(samplePayload, Charsets.UTF_8)

        val computedFromFile = Sha256Verifier.computeSha256(file)
        val computedFromStream = Sha256Verifier.computeSha256(
            ByteArrayInputStream(samplePayload.toByteArray(Charsets.UTF_8))
        )
        assertEquals(expectedLowerHash, computedFromFile)
        assertEquals(computedFromFile, computedFromStream)
        assertEquals(64, computedFromFile.length)

        val lowerResult = Sha256Verifier.verify(file, computedFromFile.lowercase())
        assertTrue(lowerResult is Sha256VerificationResult.Verified)
        assertEquals(computedFromFile, (lowerResult as Sha256VerificationResult.Verified).sha256)
        assertTrue(file.exists())

        val upperResult = Sha256Verifier.verify(file, computedFromFile.uppercase())
        assertTrue(upperResult is Sha256VerificationResult.Verified)
        assertEquals(computedFromFile, Sha256Verifier.verifyOrThrow(file, computedFromFile.uppercase()))
        assertTrue(file.exists())
    }

    @Test
    fun deletesCorruptedFileOnMismatchWhenDeleteOnFailureIsTrue() {
        val file = tempFolder.newFile("corrupted.tar.gz")
        file.writeText("tampered-content", Charsets.UTF_8)

        val wrongHash = "0".repeat(64)
        val result = Sha256Verifier.verify(file, wrongHash, deleteOnFailure = true)

        assertTrue(result is Sha256VerificationResult.Mismatch)
        assertEquals(wrongHash, (result as Sha256VerificationResult.Mismatch).expected)
        assertFalse("Corrupted file must be deleted on mismatch", file.exists())
    }

    @Test
    fun verifyOrThrowDeletesFileAndThrowsChecksumMismatchException() {
        val file = tempFolder.newFile("bad.tar.gz")
        file.writeText("unexpected-bytes", Charsets.UTF_8)

        assertThrows(ChecksumMismatchException::class.java) {
            Sha256Verifier.verifyOrThrow(file, "f".repeat(64), deleteOnFailure = true)
        }
        assertFalse("File must be deleted when verifyOrThrow fails", file.exists())
    }

    @Test
    fun preservesFileOnMismatchWhenDeleteOnFailureIsFalse() {
        val file = tempFolder.newFile("keep-me.bin")
        file.writeText("corrupted-but-kept", Charsets.UTF_8)

        val result = Sha256Verifier.verify(file, expectedLowerHash, deleteOnFailure = false)

        assertTrue(result is Sha256VerificationResult.Mismatch)
        assertTrue("File should be preserved when deleteOnFailure = false", file.exists())
    }

    @Test
    fun rejectsMalformedExpectedSha256Format() {
        val invalidHashes = listOf(
            "",
            "abc123",
            "g".repeat(64),
            "0".repeat(63),
            "0".repeat(65),
            "${"0".repeat(63)} ",
        )

        for (badHash in invalidHashes) {
            val file = tempFolder.newFile()
            file.writeText("data", Charsets.UTF_8)

            assertThrows(IllegalArgumentException::class.java) {
                Sha256Verifier.verify(file, badHash, deleteOnFailure = true)
            }
            assertFalse("File should be cleaned up on invalid expected digest", file.exists())
        }
    }
}
