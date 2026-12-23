package com.aucorp.pocketsec.domain

/**
 * Declarative module categories aligned with `schemas/module.schema.json`.
 */
enum class ModuleCategory(
    val schemaKey: String,
    val displayName: String,
) {
    NETWORK(schemaKey = "network", displayName = "Network"),
    WEB(schemaKey = "web", displayName = "Web"),
    DATABASE(schemaKey = "database", displayName = "Database"),
    PASSWORD(schemaKey = "password", displayName = "Password"),
    FORENSICS(schemaKey = "forensics", displayName = "Forensics"),
    WORDLIST(schemaKey = "wordlist", displayName = "Wordlists");

    companion object {
        private val bySchemaKey: Map<String, ModuleCategory> =
            entries.associateBy(ModuleCategory::schemaKey)

        /**
         * Resolves a [ModuleCategory] from its JSON schema key, or returns null if unknown.
         */
        fun fromSchemaKey(key: String): ModuleCategory? = bySchemaKey[key]
    }
}
