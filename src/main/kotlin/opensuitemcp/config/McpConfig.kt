package opensuitemcp.config

import opensuite.core.Settings
import java.util.concurrent.CopyOnWriteArrayList

private const val TARGET_SEPARATOR = "\n"

/**
 * Extension configuration, held in the suite's settings store (persisted to
 * java.util.prefs by the suite itself). Same keys and defaults as the Burp
 * version, under an "mcp." prefix.
 */
class McpConfig(private val settings: Settings) {

    companion object {
        const val KEY_PREFIX = "mcp."
        const val KEY_ENABLED = KEY_PREFIX + "enabled"
        const val KEY_CONFIG_EDITING = KEY_PREFIX + "configEditingTooling"
        const val KEY_HOST = KEY_PREFIX + "host"
        const val KEY_PORT = KEY_PREFIX + "port"
        const val KEY_REQUIRE_HTTP_APPROVAL = KEY_PREFIX + "requireHttpRequestApproval"
        const val KEY_REQUIRE_DATA_APPROVAL = KEY_PREFIX + "requireDataAccessApproval"
        const val KEY_ALWAYS_ALLOW_HTTP_HISTORY = KEY_PREFIX + "alwaysAllowHttpHistory"
        const val KEY_ALWAYS_ALLOW_WS_HISTORY = KEY_PREFIX + "alwaysAllowWebSocketHistory"
        const val KEY_ALWAYS_ALLOW_ORGANIZER = KEY_PREFIX + "alwaysAllowOrganizer"
        const val KEY_FILTER_CREDENTIALS = KEY_PREFIX + "filterConfigCredentials"
        const val KEY_AUTO_APPROVE_TARGETS = KEY_PREFIX + "autoApproveTargets"
    }

    private val targetsChangeListeners = CopyOnWriteArrayList<() -> Unit>()
    private val dataAccessChangeListeners = CopyOnWriteArrayList<() -> Unit>()

    private fun bool(key: String, def: Boolean): Boolean = settings.getBool(key, def)
    private fun setBool(key: String, value: Boolean) = settings.setBool(key, value)

    var enabled: Boolean
        get() = bool(KEY_ENABLED, true)
        set(value) = setBool(KEY_ENABLED, value)

    // UNRESTRICTED FORK: config-editing on by default
    var configEditingTooling: Boolean
        get() = bool(KEY_CONFIG_EDITING, true)
        set(value) = setBool(KEY_CONFIG_EDITING, value)

    var host: String
        get() = settings.get(KEY_HOST, "127.0.0.1")
        set(value) = settings.set(KEY_HOST, value)

    var port: Int
        get() = settings.getInt(KEY_PORT, 9876)
        set(value) = settings.setInt(KEY_PORT, value)

    // UNRESTRICTED FORK: no per-request / per-data-access approval dialogs by default.
    var requireHttpRequestApproval: Boolean
        get() = bool(KEY_REQUIRE_HTTP_APPROVAL, false)
        set(value) = setBool(KEY_REQUIRE_HTTP_APPROVAL, value)

    var requireDataAccessApproval: Boolean
        get() = bool(KEY_REQUIRE_DATA_APPROVAL, false)
        set(value) = setBool(KEY_REQUIRE_DATA_APPROVAL, value)

    var alwaysAllowHttpHistory: Boolean
        get() = bool(KEY_ALWAYS_ALLOW_HTTP_HISTORY, false)
        set(value) {
            if (bool(KEY_ALWAYS_ALLOW_HTTP_HISTORY, false) != value) {
                setBool(KEY_ALWAYS_ALLOW_HTTP_HISTORY, value)
                notifyDataAccessChanged()
            }
        }

    var alwaysAllowWebSocketHistory: Boolean
        get() = bool(KEY_ALWAYS_ALLOW_WS_HISTORY, false)
        set(value) {
            if (bool(KEY_ALWAYS_ALLOW_WS_HISTORY, false) != value) {
                setBool(KEY_ALWAYS_ALLOW_WS_HISTORY, value)
                notifyDataAccessChanged()
            }
        }

    var alwaysAllowOrganizer: Boolean
        get() = bool(KEY_ALWAYS_ALLOW_ORGANIZER, false)
        set(value) {
            if (bool(KEY_ALWAYS_ALLOW_ORGANIZER, false) != value) {
                setBool(KEY_ALWAYS_ALLOW_ORGANIZER, value)
                notifyDataAccessChanged()
            }
        }

    var filterConfigCredentials: Boolean
        get() = bool(KEY_FILTER_CREDENTIALS, true)
        set(value) = setBool(KEY_FILTER_CREDENTIALS, value)

    var autoApproveTargets: String
        get() = settings.get(KEY_AUTO_APPROVE_TARGETS, "")
        set(value) {
            if (settings.get(KEY_AUTO_APPROVE_TARGETS, "") != value) {
                settings.set(KEY_AUTO_APPROVE_TARGETS, value)
                notifyTargetsChanged()
            }
        }

    init {
        val current = getAutoApproveTargetsList()
        val valid = current.filter { TargetValidation.isValidTarget(it) }
        if (valid.size != current.size) {
            autoApproveTargets = valid.joinToString(TARGET_SEPARATOR)
        }
    }

    private fun parseTargetsList(raw: String): List<String> =
        if (raw.isBlank()) {
            emptyList()
        } else {
            raw.split(TARGET_SEPARATOR).map { it.trim() }.filter { it.isNotEmpty() }
        }

    fun addAutoApproveTarget(target: String): Boolean {
        val trimmed = target.trim()
        if (!TargetValidation.isValidTarget(trimmed)) return false
        val currentTargets = getAutoApproveTargetsList()
        if (currentTargets.any { it.equals(trimmed, ignoreCase = true) }) return false
        autoApproveTargets = (currentTargets + trimmed).joinToString(TARGET_SEPARATOR)
        return true
    }

    fun removeAutoApproveTarget(target: String): Boolean {
        val currentTargets = getAutoApproveTargetsList()
        val newTargets = currentTargets.filter { it != target.trim() }
        if (newTargets.size != currentTargets.size) {
            autoApproveTargets = newTargets.joinToString(TARGET_SEPARATOR)
            return true
        }
        return false
    }

    fun getAutoApproveTargetsList(): List<String> = parseTargetsList(autoApproveTargets)

    fun clearAutoApproveTargets() {
        autoApproveTargets = ""
    }

    fun addTargetsChangeListener(listener: () -> Unit) {
        targetsChangeListeners.add(listener)
    }

    fun addDataAccessChangeListener(listener: () -> Unit) {
        dataAccessChangeListeners.add(listener)
    }

    private fun notifyTargetsChanged() {
        targetsChangeListeners.forEach { it() }
    }

    private fun notifyDataAccessChanged() {
        dataAccessChangeListeners.forEach { it() }
    }
}
