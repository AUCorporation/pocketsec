package com.aucorp.pocketsec.domain

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable

/**
 * Declarative module categories aligned with `schemas/module.schema.json`.
 */
@Serializable
enum class ModuleCategory(
    val schemaKey: String,
    val displayName: String,
) {
    @SerialName("network")
    NETWORK(schemaKey = "network", displayName = "Network"),

    @SerialName("web")
    WEB(schemaKey = "web", displayName = "Web"),

    @SerialName("database")
    DATABASE(schemaKey = "database", displayName = "Database"),

    @SerialName("password")
    PASSWORD(schemaKey = "password", displayName = "Password"),

    @SerialName("forensics")
    FORENSICS(schemaKey = "forensics", displayName = "Forensics"),

    @SerialName("wordlist")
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
