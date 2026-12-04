package opensuitemcp.security

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import java.awt.Frame

/**
 * Finds the Open Suite main frame or the largest available frame as fallback.
 */
fun findSuiteFrame(): Frame? {
    val suiteIdentifiers = listOf("Open Suite", "opensuite", "suite")

    return Frame.getFrames().find { frame ->
        frame.isVisible && frame.isDisplayable && suiteIdentifiers.any { identifier ->
            frame.title.contains(identifier, ignoreCase = true) ||
                    frame.javaClass.name.contains(identifier, ignoreCase = true) ||
                    frame.javaClass.simpleName.contains(identifier, ignoreCase = true)
        }
    } ?: Frame.getFrames()
        .filter { it.isVisible && it.isDisplayable }
        .maxByOrNull { it.width * it.height }
}

// Keys that hold credential-bearing values in exported options JSON.
private val SENSITIVE_KEYS = setOf(
    "password",             // socks proxy, platform auth, upstream proxy, client certs, app login
    "certificate_password", // proxy request listener PKCS12 password
    "hashed_key",           // REST API key (SHA-256 of the actual key)
)

private const val REDACTED = "*****"

fun filterConfigCredentials(json: String): String {
    return try {
        Json.encodeToString(filterJsonElement(Json.parseToJsonElement(json)))
    } catch (_: Exception) {
        // Fail closed: do not echo the original or the parser's message (it
        // quotes surrounding input, which can include credential values).
        """{"error":"failed to parse config json"}"""
    }
}

private fun filterJsonElement(element: JsonElement): JsonElement = when (element) {
    is JsonObject -> JsonObject(element.mapValues { (key, value) -> filterValue(key, value) })
    is JsonArray -> JsonArray(element.map(::filterJsonElement))
    else -> element
}

private fun filterValue(key: String, value: JsonElement): JsonElement =
    if (isSensitiveKey(key) && value is JsonPrimitive) {
        // Redact any primitive (string, number, boolean) — a numeric or
        // boolean credential value must not slip through a string-only gate.
        JsonPrimitive(REDACTED)
    } else {
        filterJsonElement(value)
    }

private fun isSensitiveKey(key: String): Boolean =
    // Exports use lowercase keys; fast path avoids a copy per key.
    key in SENSITIVE_KEYS || key.lowercase() in SENSITIVE_KEYS
