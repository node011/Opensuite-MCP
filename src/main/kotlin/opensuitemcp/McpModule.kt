package opensuitemcp

import opensuite.core.SuiteContext
import opensuite.core.ToolModule
import opensuitemcp.config.McpConfig
import opensuitemcp.server.KtorServerManager
import java.util.concurrent.atomic.AtomicReference

/**
 * The MCP server as an Open Suite tool: an "mcp" tab that runs a local
 * Model Context Protocol server over the suite's proxy history, site map,
 * collaborator and scanner, ported from the Burp extension of the same
 * design.
 */
class McpModule : ToolModule {

    private val manager = AtomicReference<KtorServerManager?>()
    private var ui: McpToolPanel? = null

    override fun name(): String = "mcp"

    override fun tabs(): Array<ToolModule.Tab> {
        val panel = ui
        return if (panel != null) arrayOf(ToolModule.Tab("mcp+", panel.component)) else emptyArray()
    }

    override fun init(ctx: SuiteContext) {
        val config = McpConfig(ctx.settings())
        val serverManager = KtorServerManager(ctx, config)
        manager.set(serverManager)

        // The suite calls every ToolModule method off the event thread; the
        // panel builds itself here and only touches Swing through
        // invokeLater from then on.
        val panel = McpToolPanel(config, serverManager)
        ui = panel

        if (config.enabled) {
            serverManager.start { state -> panel.updateServerState(state) }
        }
    }

    override fun shutdown() {
        manager.get()?.shutdown()
    }

    /**
     * Working state saved with the project: only JDK value types, as the
     * contract asks. The configuration itself lives in the suite settings
     * store, which persists on its own.
     */
    override fun saveState(): java.io.Serializable? = null
}
