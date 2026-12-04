package opensuitemcp

import opensuitemcp.config.McpConfig
import opensuitemcp.server.KtorServerManager
import opensuitemcp.server.ServerState
import opensuite.ui.Ui
import java.awt.BorderLayout
import java.awt.GridBagLayout
import javax.swing.Box
import javax.swing.JCheckBox
import javax.swing.JLabel
import javax.swing.JPanel
import javax.swing.JTextField
import javax.swing.SwingUtilities

/**
 * The "mcp+" tab: server on/off, host and port, the approval switches, the
 * auto-approve target list, and the live server state line. Built once on
 * the extension's thread; every later Swing touch goes through invokeLater.
 */
class McpToolPanel(
    private val config: McpConfig,
    private val serverManager: KtorServerManager
) {

    val component: JPanel = JPanel(BorderLayout())

    private val enabledCheck = Ui.check("Run the MCP server", config.enabled)
    private val hostField = Ui.field(config.host, 12)
    private val portField = Ui.field(config.port.toString(), 6)
    private val configEditingCheck =
        Ui.check("Enable tools that can edit your config", config.configEditingTooling)
    private val requireHttpApprovalCheck =
        Ui.check("Ask before each HTTP request", config.requireHttpRequestApproval)
    private val requireDataApprovalCheck =
        Ui.check("Ask before each data access", config.requireDataAccessApproval)
    private val filterCredentialsCheck =
        Ui.check("Filter credentials from config exports", config.filterConfigCredentials)
    private val targetsArea = javax.swing.JTextArea(config.autoApproveTargets, 6, 32)
    private val stateLabel = Ui.label("stopped")

    init {
        enabledCheck.toolTipText = "Serve the suite's tools over the Model Context Protocol"
        hostField.toolTipText = "Address the MCP server listens on"
        portField.toolTipText = "Port the MCP server listens on"
        targetsArea.toolTipText =
            "Hosts an MCP client may send HTTP requests to without asking. One per line: host, host:port or *.domain"

        enabledCheck.addActionListener {
            save()
            config.enabled = enabledCheck.isSelected
        serverManager.onEnabled(enabledCheck.isSelected) { state -> updateServerState(state) }
        }
        configEditingCheck.addActionListener { config.configEditingTooling = configEditingCheck.isSelected }
        requireHttpApprovalCheck.addActionListener { config.requireHttpRequestApproval = requireHttpApprovalCheck.isSelected }
        requireDataApprovalCheck.addActionListener { config.requireDataAccessApproval = requireDataApprovalCheck.isSelected }
        filterCredentialsCheck.addActionListener { config.filterConfigCredentials = filterCredentialsCheck.isSelected }
        targetsArea.document.addDocumentListener(object : javax.swing.event.DocumentListener {
            override fun insertUpdate(e: javax.swing.event.DocumentEvent) { targetsEdited() }
            override fun removeUpdate(e: javax.swing.event.DocumentEvent) { targetsEdited() }
            override fun changedUpdate(e: javax.swing.event.DocumentEvent) { targetsEdited() }
        })

        val form = JPanel(GridBagLayout())
        val gc = java.awt.GridBagConstraints()
        gc.insets = java.awt.Insets(4, 6, 4, 6)
        gc.anchor = java.awt.GridBagConstraints.WEST
        gc.gridx = 0; gc.gridy = 0
        form.add(enabledCheck, gc)
        gc.gridy = 1
        form.add(configEditingCheck, gc)
        gc.gridy = 2
        form.add(requireHttpApprovalCheck, gc)
        gc.gridy = 3
        form.add(requireDataApprovalCheck, gc)
        gc.gridy = 4
        form.add(filterCredentialsCheck, gc)

        val hostPort = Ui.form(
            "host:", hostField,
            "port:", portField
        )

        val targets = JPanel(BorderLayout(6, 6))
        targets.add(Ui.label("auto-approve targets:"), BorderLayout.NORTH)
        targets.add(Ui.scroll(targetsArea), BorderLayout.CENTER)

        val top = Ui.vbox(
            Ui.heading("MCP server"),
            form,
            hostPort
        )
        val body = JPanel(BorderLayout(10, 10))
        body.add(Ui.scroll(top), BorderLayout.NORTH)
        body.add(targets, BorderLayout.CENTER)
        body.add(stateLabel, BorderLayout.SOUTH)

        component.add(body, BorderLayout.CENTER)
    }

    @Volatile
    private var targetsSavePending = false

    private fun targetsEdited() {
        // The document fires per keystroke; coalesce to one write per pause.
        if (targetsSavePending) return
        targetsSavePending = true
        Thread {
            Thread.sleep(500)
            SwingUtilities.invokeLater {
                targetsSavePending = false
                config.autoApproveTargets = targetsArea.text
            }
        }.apply { isDaemon = true }.start()
    }

    private fun save() {
        config.host = hostField.text.trim().ifEmpty { "127.0.0.1" }
        config.port = portField.text.trim().toIntOrNull() ?: 9876
    }

    /** The state line. Called from the server manager's threads. */
    fun updateServerState(state: ServerState) {
        val text = when (state) {
            is ServerState.Starting -> "starting..."
            is ServerState.Running -> "running on ${config.host}:${config.port}"
            is ServerState.Stopping -> "stopping..."
            is ServerState.Stopped -> "stopped"
            is ServerState.Failed -> "failed: ${state.exception.message}"
        }
        SwingUtilities.invokeLater { stateLabel.text = text }
    }
}
