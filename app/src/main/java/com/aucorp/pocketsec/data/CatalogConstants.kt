package com.aucorp.pocketsec.data

/**
 * Asset path constants for the bundled offline tool catalog, documentation guides, and licenses.
 */
object CatalogConstants {
    const val CATALOG_DIR: String = "catalog/"
    const val CATALOG_INDEX_PATH: String = "catalog/index.json"
    const val GUIDES_DIR: String = "guides/"
    const val LICENSES_DIR: String = "licenses/"
    const val THIRD_PARTY_LICENSES_PATH: String = "licenses/third_party_licenses.md"
    val BUNDLED_LICENSE_FILES: List<String> = listOf(
        "GPL-2.0.txt",
        "LGPL-3.0.txt",
        "GPL-3.0.txt",
        "Apache-2.0.txt",
    )
}
