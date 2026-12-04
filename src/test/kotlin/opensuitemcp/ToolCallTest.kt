package opensuitemcp

import io.modelcontextprotocol.kotlin.sdk.CallToolRequest
import io.modelcontextprotocol.kotlin.sdk.CallToolResult
import io.modelcontextprotocol.kotlin.sdk.Implementation
import io.modelcontextprotocol.kotlin.sdk.ServerCapabilities
import io.modelcontextprotocol.kotlin.sdk.TextContent
import io.modelcontextprotocol.kotlin.sdk.server.Server
import io.modelcontextprotocol.kotlin.sdk.server.ServerOptions
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import opensuite.core.Settings
import opensuite.core.SuiteContext
import opensuitemcp.config.McpConfig
import opensuitemcp.tools.registerTools
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class ToolCallTest {

    private fun newServer(ctx: SuiteContext, config: McpConfig): Server = Server(
        Implementation("test", "0"),
        ServerOptions(
            ServerCapabilities(
                tools = ServerCapabilities.Tools(false)
            )
        )
    ).also { server -> server.registerTools(ctx, config) }

    private fun call(server: Server, name: String, argsJson: String): String {
        val args = Json.parseToJsonElement(argsJson) as JsonObject
        val handler = server.tools.getValue(name).handler
        val result = runBlocking { handler(CallToolRequest(name, args)) }
        return result.content.filterIsInstance<TextContent>().joinToString("") { it.text ?: "" }
    }

    @Test
    fun urlEncodeWorks() {
        val server = newServer(SuiteContext(), McpConfig(Settings()))
        assertEquals("hello+world%2Ftest", call(server, "url_encode", """{"content":"hello world/test"}"""))
    }

    @Test
    fun base64EncodeWorks() {
        val server = newServer(SuiteContext(), McpConfig(Settings()))
        assertEquals("b3Blbi1zdWl0ZSBtY3A=", call(server, "base64_encode", """{"content":"open-suite mcp"}"""))
    }

    @Test
    fun urlDecodeWorks() {
        val server = newServer(SuiteContext(), McpConfig(Settings()))
        assertEquals("hello world/test", call(server, "url_decode", """{"content":"hello+world%2Ftest"}"""))
    }

    @Test
    fun generateRandomStringLengthMatches() {
        val server = newServer(SuiteContext(), McpConfig(Settings()))
        val out = call(server, "generate_random_string", """{"length":16,"characterSet":"abcdef0123456789"}""")
        assertEquals(16, out.length)
        assertTrue(out.all { it in "abcdef0123456789" })
    }
    @Test
    fun setProjectOptionsWritesSettings() {
        val settings = Settings()
        val config = McpConfig(settings)
        config.configEditingTooling = true
        val server = newServer(SuiteContext(), config)
        val out = call(server, "set_project_options", """{"json":"{\"test.key.a\":\"one\",\"test.key.b\":\"2\"}"}""")
        assertEquals("Project configuration has been applied (2 settings changed)", out)
        assertEquals("one", settings.get("test.key.a", ""))
        assertEquals("2", settings.get("test.key.b", ""))
        settings.remove("test.key.a")
        settings.remove("test.key.b")
    }

    @Test
    fun setUserOptionsRemovesOnNull() {
        val settings = Settings()
        settings.set("test.key.c", "old")
        val config = McpConfig(settings)
        config.configEditingTooling = true
        val server = newServer(SuiteContext(), config)
        val out = call(server, "set_user_options", """{"json":"{\"test.key.c\":null}"}""")
        assertEquals("User configuration has been applied (1 settings changed)", out)
        // The tool removed the key through the context's own Settings; read it
        // back through a fresh instance so the persisted store, not this
        // test's in-memory copy, is what answers.
        assertEquals("fallback", Settings().get("test.key.c", "fallback"))
    }

    @Test
    fun setProjectOptionsRespectsConfigEditingToggle() {
        val settings = Settings()
        val config = McpConfig(settings)
        config.configEditingTooling = false
        val server = newServer(SuiteContext(), config)
        val out = call(server, "set_project_options", """{"json":"{\"test.key.d\":\"x\"}"}""")
        assertTrue(out.contains("disabled configuration editing"))
        assertEquals("", settings.get("test.key.d", ""))
    }

    @Test
    fun allToolsRegister() {
        val server = newServer(SuiteContext(), McpConfig(Settings()))
        val names = server.tools.keys
        assertEquals(34, names.size)
        assertTrue("send_http1_request" in names)
        assertTrue("get_proxy_http_history_latest" in names)
        assertTrue("repeater_send" in names)
    }
}
