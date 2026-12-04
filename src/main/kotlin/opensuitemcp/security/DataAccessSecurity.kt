package opensuitemcp.security

import opensuitemcp.config.McpConfig
import javax.swing.JOptionPane
import javax.swing.SwingUtilities
import kotlin.coroutines.resume
import kotlin.coroutines.suspendCoroutine

enum class DataAccessType {
    HTTP_HISTORY, WEBSOCKET_HISTORY, ORGANIZER;
}

/**
 * Asks on the event thread whether an MCP client may read the suite's
 * history. The dialog is modal, so the coroutine stays parked until the user
 * answers; auto-approve answers persist through McpConfig.
 */
object DataAccessSecurity {

    suspend fun checkDataAccessPermission(accessType: DataAccessType, config: McpConfig): Boolean {
        if (!config.requireDataAccessApproval) {
            return true
        }

        val isAlwaysAllowed = when (accessType) {
            DataAccessType.HTTP_HISTORY -> config.alwaysAllowHttpHistory
            DataAccessType.WEBSOCKET_HISTORY -> config.alwaysAllowWebSocketHistory
            DataAccessType.ORGANIZER -> config.alwaysAllowOrganizer
        }

        if (isAlwaysAllowed) {
            return true
        }

        return suspendCoroutine { continuation ->
            SwingUtilities.invokeLater {
                val accessTypeName = when (accessType) {
                    DataAccessType.HTTP_HISTORY -> "HTTP history"
                    DataAccessType.WEBSOCKET_HISTORY -> "WebSocket history"
                    DataAccessType.ORGANIZER -> "Organizer items"
                }

                val message = buildString {
                    appendLine("An MCP client is requesting access to your Open Suite $accessTypeName.")
                    appendLine()
                    appendLine("This may include sensitive data from previous web sessions.")
                    appendLine("Choose how you would like to respond:")
                }

                val options = arrayOf(
                    "Allow Once", "Always Allow $accessTypeName", "Deny"
                )

                val frame = findSuiteFrame()

                val result = JOptionPane.showOptionDialog(
                    frame, message, "MCP Data Access Request",
                    JOptionPane.DEFAULT_OPTION, JOptionPane.QUESTION_MESSAGE,
                    null, options, options.last()
                )

                when (result) {
                    0 -> continuation.resume(true)
                    1 -> {
                        when (accessType) {
                            DataAccessType.HTTP_HISTORY -> config.alwaysAllowHttpHistory = true
                            DataAccessType.WEBSOCKET_HISTORY -> config.alwaysAllowWebSocketHistory = true
                            DataAccessType.ORGANIZER -> config.alwaysAllowOrganizer = true
                        }
                        continuation.resume(true)
                    }

                    else -> continuation.resume(false)
                }
            }
        }
    }
}
