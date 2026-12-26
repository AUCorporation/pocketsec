package com.aucorp.pocketsec.data.packages

import com.aucorp.pocketsec.domain.ModuleCategory
import com.aucorp.pocketsec.domain.model.InstallSource
import com.aucorp.pocketsec.domain.model.LegalDistribution
import com.aucorp.pocketsec.domain.model.ModuleLegal
import com.aucorp.pocketsec.domain.model.ToolManifest
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File

class StorageUsageCalculatorTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    @Test
    fun attributesNiktoAndPerlNetSsleayAlongsideExiftoolWithoutDoubleCountingSharedPerlOrTls() {
        val rootfsDir = tempFolder.newFolder("rootfs-nikto-exiftool")
        val logsDir = tempFolder.newFolder("logs-nikto-exiftool")

        // Shared base / runtime files that must remain in alpineRootfsBytes.
        val perlBin = File(rootfsDir, "usr/bin/perl").apply {
            parentFile?.mkdirs()
            writeBytes(ByteArray(32_000) { 0x10 })
        }
        val libCrypto = File(rootfsDir, "usr/lib/libcrypto.so.3").apply {
            parentFile?.mkdirs()
            writeBytes(ByteArray(24_000) { 0x11 })
        }
        val libSsl = File(rootfsDir, "usr/lib/libssl.so.3").apply {
            parentFile?.mkdirs()
            writeBytes(ByteArray(12_000) { 0x12 })
        }
        val caBundle = File(rootfsDir, "etc/ssl/certs/ca-certificates.crt").apply {
            parentFile?.mkdirs()
            writeBytes(ByteArray(8_000) { 0x13 })
        }

        // Nikto + perl-net-ssleay files (attributed exclusively to nikto).
        val niktoBin = File(rootfsDir, "usr/bin/nikto.pl").apply {
            parentFile?.mkdirs()
            writeBytes(ByteArray(3_000) { 0x20 })
        }
        val niktoDb = File(rootfsDir, "etc/nikto/databases/db_tests").apply {
            parentFile?.mkdirs()
            writeBytes(ByteArray(14_000) { 0x21 })
        }
        val ssleayPm = File(rootfsDir, "usr/lib/perl5/vendor_perl/Net/SSLeay.pm").apply {
            parentFile?.mkdirs()
            writeBytes(ByteArray(9_500) { 0x22 })
        }
        val ssleaySo = File(rootfsDir, "usr/lib/perl5/vendor_perl/auto/Net/SSLeay/SSLeay.so").apply {
            parentFile?.mkdirs()
            writeBytes(ByteArray(18_500) { 0x23 })
        }

        // ExifTool files (attributed exclusively to exiftool, sharing perl).
        val exiftoolBin = File(rootfsDir, "usr/bin/exiftool").apply {
            parentFile?.mkdirs()
            writeBytes(ByteArray(4_500) { 0x30 })
        }
        val exiftoolPm = File(rootfsDir, "usr/share/perl5/vendor_perl/Image/ExifTool.pm").apply {
            parentFile?.mkdirs()
            writeBytes(ByteArray(11_500) { 0x31 })
        }

        val apkDbFile = File(rootfsDir, "lib/apk/db/installed").apply {
            parentFile?.mkdirs()
            writeText(
                """
                P:perl
                F:usr/bin
                R:perl

                P:libcrypto3
                F:usr/lib
                R:libcrypto.so.3

                P:libssl3
                D:libcrypto3
                F:usr/lib
                R:libssl.so.3

                P:ca-certificates-bundle
                F:etc/ssl/certs
                R:ca-certificates.crt

                P:nikto
                D:perl perl-net-ssleay
                F:usr/bin
                R:nikto.pl
                F:etc/nikto/databases
                R:db_tests

                P:perl-net-ssleay
                D:perl libcrypto3 libssl3 ca-certificates-bundle
                F:usr/lib/perl5/vendor_perl/Net
                R:SSLeay.pm
                F:usr/lib/perl5/vendor_perl/auto/Net/SSLeay
                R:SSLeay.so

                P:exiftool
                D:perl
                F:usr/bin
                R:exiftool
                F:usr/share/perl5/vendor_perl/Image
                R:ExifTool.pm

                """.trimIndent(),
                Charsets.UTF_8,
            )
        }

        val niktoManifest = ToolManifest(
            id = "nikto",
            name = "Nikto",
            category = ModuleCategory.WEB,
            binary = "nikto.pl",
            installSource = InstallSource.ALPINE_APK,
            packages = listOf("nikto", "perl-net-ssleay"),
            estimatedSizeMb = 20.0,
            guidePath = "guides/nikto.md",
            legal = TEST_LEGAL,
            parameters = emptyList(),
        )
        val exiftoolManifest = ToolManifest(
            id = "exiftool",
            name = "ExifTool",
            category = ModuleCategory.FORENSICS,
            binary = "exiftool",
            installSource = InstallSource.ALPINE_APK,
            packages = listOf("exiftool"),
            estimatedSizeMb = 5.0,
            guidePath = "guides/exiftool.md",
            legal = TEST_LEGAL,
            parameters = emptyList(),
        )

        val records = listOf(
            InstalledModuleRecord("nikto", InstallSource.ALPINE_APK, emptyList(), 1L),
            InstalledModuleRecord("exiftool", InstallSource.ALPINE_APK, emptyList(), 2L),
        )

        val breakdown = StorageUsageCalculator.calculateBreakdown(
            rootfsDir = rootfsDir,
            logsDir = logsDir,
            installedModules = records,
            manifestsById = mapOf(
                "nikto" to niktoManifest,
                "exiftool" to exiftoolManifest,
            ),
        )

        val expectedNiktoBytes = niktoBin.length() + niktoDb.length() + ssleayPm.length() + ssleaySo.length()
        val expectedExiftoolBytes = exiftoolBin.length() + exiftoolPm.length()
        val expectedSharedBaseBytes =
            perlBin.length() + libCrypto.length() + libSsl.length() + caBundle.length() + apkDbFile.length()

        assertEquals(expectedNiktoBytes, breakdown.perModuleBytes["nikto"])
        assertEquals(expectedExiftoolBytes, breakdown.perModuleBytes["exiftool"])
        assertEquals(expectedNiktoBytes + expectedExiftoolBytes, breakdown.installedModulesBytes)
        assertEquals(expectedSharedBaseBytes, breakdown.alpineRootfsBytes)
        assertEquals(0L, breakdown.wordlistsBytes)

        val totalRootfsBytes = StorageUsageCalculator.calculateSizeBytes(rootfsDir)
        assertEquals(
            totalRootfsBytes,
            breakdown.alpineRootfsBytes + breakdown.installedModulesBytes + breakdown.wordlistsBytes,
        )
    }

    private companion object {
        val TEST_LEGAL = ModuleLegal(
            licenseSpdx = "GPL-2.0-only",
            upstreamUrl = "https://example.org/upstream",
            licenseUrl = "https://example.org/license",
            distribution = LegalDistribution.RUNTIME_DOWNLOAD,
        )
    }
}
