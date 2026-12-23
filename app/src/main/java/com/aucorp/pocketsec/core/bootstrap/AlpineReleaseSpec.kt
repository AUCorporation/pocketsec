package com.aucorp.pocketsec.core.bootstrap

/**
 * Pinned official Alpine Linux minirootfs release metadata for a specific Android ABI.
 */
data class AlpineReleaseSpec(
    val version: String,
    val androidAbi: String,
    val alpineArch: String,
    val url: String,
    val sizeBytes: Long,
    val sha256: String,
)

/**
 * Official SHA-256-pinned Alpine Linux 3.21.10 minirootfs releases from `dl-cdn.alpinelinux.org`.
 */
object AlpineReleaseCatalog {

    const val VERSION: String = "3.21.10"

    val ARM64_V8A: AlpineReleaseSpec = AlpineReleaseSpec(
        version = VERSION,
        androidAbi = "arm64-v8a",
        alpineArch = "aarch64",
        url = "https://dl-cdn.alpinelinux.org/alpine/v3.21/releases/aarch64/alpine-minirootfs-3.21.10-aarch64.tar.gz",
        sizeBytes = 3831092L,
        sha256 = "fc957a820e80660eec7c1dde2b619385f153f1c04d0eb537449eb6b6c24ba107",
    )

    val ARMEABI_V7A: AlpineReleaseSpec = AlpineReleaseSpec(
        version = VERSION,
        androidAbi = "armeabi-v7a",
        alpineArch = "armv7",
        url = "https://dl-cdn.alpinelinux.org/alpine/v3.21/releases/armv7/alpine-minirootfs-3.21.10-armv7.tar.gz",
        sizeBytes = 3001244L,
        sha256 = "ec4f55df5f302ddcb92ebeae5d72f5a9155c2c0046e5b1136e9be2f7005128fe",
    )

    /**
     * Resolves the pinned Alpine minirootfs spec for [androidAbi], or returns null if unsupported.
     */
    fun forAbi(androidAbi: String): AlpineReleaseSpec? = when (androidAbi) {
        "arm64-v8a" -> ARM64_V8A
        "armeabi-v7a" -> ARMEABI_V7A
        else -> null
    }

    /**
     * Returns all supported Android ABIs in preference order.
     */
    fun supportedAbis(): List<String> = listOf("arm64-v8a", "armeabi-v7a")
}
