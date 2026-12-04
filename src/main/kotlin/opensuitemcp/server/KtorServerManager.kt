package opensuitemcp.server

import opensuite.core.Alert
import opensuite.core.HttpClient
import opensuite.core.HttpMessage
import opensuite.core.HttpService
import opensuite.core.SuiteContext
import io.ktor.http.*
import io.ktor.server.application.*
import io.ktor.server.engine.*
import io.ktor.server.netty.*
import io.ktor.server.plugins.cors.routing.*
import io.ktor.server.request.*
import io.ktor.server.response.*
import io.modelcontextprotocol.kotlin.sdk.Implementation
import io.modelcontextprotocol.kotlin.sdk.ServerCapabilities
import io.modelcontextprotocol.kotlin.sdk.server.Server
import io.modelcontextprotocol.kotlin.sdk.server.ServerOptions
import io.modelcontextprotocol.kotlin.sdk.server.mcp
import opensuitemcp.config.McpConfig
import opensuitemcp.tools.registerTools
import java.net.URI
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.function.Consumer

class KtorServerManager(private val ctx: SuiteContext, private val config: McpConfig) {

    private companion object {
        // Hoisted: rebuilt per request inside the interceptor before.
        val ALLOWED_HOSTS = setOf("localhost", "127.0.0.1")
        val BROWSER_INDICATORS = listOf(
            "mozilla/", "chrome/", "safari/", "webkit/", "gecko/", "firefox/", "edge/", "opera/", "browser"
        )
    }

    @Volatile
    private var server: EmbeddedServer<*, *>? = null
    private val executor: ExecutorService = Executors.newSingleThreadExecutor()

    // The suite's listener stand-ins call back on the extension thread; only
    // the Swing half of the tab is posted to the event thread.
    private val alert: Consumer<String> = Consumer { message -> ctx.alert("mcp", message) }

    /** The tab's on/off checkbox: start or stop the server and report each state. */
    fun onEnabled(enabled: Boolean, callback: (ServerState) -> Unit) {
        if (enabled) {
            start(callback)
        } else {
            stop(callback)
        }
    }
    fun start(callback: (ServerState) -> Unit) {
        callback(ServerState.Starting)

        executor.submit {
            try {
                server?.stop(1000, 5000)
                server = null

                val mcpServer = Server(
                    serverInfo = Implementation("open-suite", "1.3.0"), options = ServerOptions(
                        capabilities = ServerCapabilities(
                            tools = ServerCapabilities.Tools(listChanged = false)
                        )
                    )
                )

                server = embeddedServer(Netty, port = config.port, host = config.host) {
                    install(CORS) {
                        allowHost("localhost:${config.port}")
                        allowHost("127.0.0.1:${config.port}")

                        allowMethod(HttpMethod.Get)
                        allowMethod(HttpMethod.Post)

                        allowHeader(HttpHeaders.ContentType)
                        allowHeader(HttpHeaders.Accept)
                        allowHeader("Last-Event-ID")

                        allowCredentials = false
                        allowNonSimpleContentTypes = true
                        maxAgeInSeconds = 3600
                    }

                    intercept(ApplicationCallPipeline.Call) {
                        val origin = call.request.header("Origin")
                        val host = call.request.header("Host")
                        val referer = call.request.header("Referer")
                        val userAgent = call.request.header("User-Agent")

                        if (origin != null && !isValidOrigin(origin)) {
                            alert.accept("Blocked DNS rebinding attack from origin: $origin")
                            call.respond(HttpStatusCode.Forbidden)
                            return@intercept
                        } else if (isBrowserRequest(userAgent)) {
                            alert.accept("Blocked browser request without Origin header")
                            call.respond(HttpStatusCode.Forbidden)
                            return@intercept
                        }

                        if (host != null && !isValidHost(host, config.port)) {
                            alert.accept("Blocked DNS rebinding attack from host: $host")
                            call.respond(HttpStatusCode.Forbidden)
                            return@intercept
                        }

                        if (referer != null && !isValidReferer(referer)) {
                            alert.accept("Blocked suspicious request from referer: $referer")
                            call.respond(HttpStatusCode.Forbidden)
                            return@intercept
                        }

                        call.response.header("X-Frame-Options", "DENY")
                        call.response.header("X-Content-Type-Options", "nosniff")
                        call.response.header("Referrer-Policy", "same-origin")
                        call.response.header("Content-Security-Policy", "default-src 'none'")
                    }

                    mcp {
                        mcpServer
                    }

                    mcpServer.registerTools(ctx, config)
                }.apply {
                    start(wait = false)
                }

                alert.accept("Started MCP server on ${config.host}:${config.port}")
                callback(ServerState.Running)

            } catch (e: Exception) {
                alert.accept("MCP server failed to start: $e")
                callback(ServerState.Failed(e))
            }
        }
    }

    fun stop(callback: (ServerState) -> Unit) {
        callback(ServerState.Stopping)

        executor.submit {
            try {
                server?.stop(1000, 5000)
                server = null
                alert.accept("Stopped MCP server")
                callback(ServerState.Stopped)
            } catch (e: Exception) {
                alert.accept("MCP server failed to stop: $e")
                callback(ServerState.Failed(e))
            }
        }
    }

    fun shutdown() {
        // Route through the executor: start/stop run there, so this
        // serializes with any in-flight start and cannot leak a server
        // installed after this call.
        executor.submit {
            try {
                server?.stop(1000, 5000)
            } catch (_: Exception) {
            }
            server = null
        }
        executor.shutdown()
        executor.awaitTermination(10, TimeUnit.SECONDS)
    }

    private fun isValidOrigin(origin: String): Boolean {
        return try {
            val url = URI(origin).toURL()
            val hostname = url.host.lowercase()

            hostname in ALLOWED_HOSTS
        } catch (_: Exception) {
            false
        }
    }

    private fun isBrowserRequest(userAgent: String?): Boolean {
        if (userAgent == null) return false

        val userAgentLower = userAgent.lowercase()
        return BROWSER_INDICATORS.any { userAgentLower.contains(it) }
    }

    private fun isValidHost(host: String, expectedPort: Int): Boolean {
        return try {
            val parts = host.split(":")
            val hostname = parts[0].lowercase()
            val port = if (parts.size > 1) parts[1].toIntOrNull() else null

            if (hostname !in ALLOWED_HOSTS) {
                return false
            }

            if (port != null && port != expectedPort) {
                return false
            }

            true
        } catch (_: Exception) {
            false
        }
    }

    private fun isValidReferer(referer: String): Boolean {
        return try {
            val url = URI(referer).toURL()
            val hostname = url.host.lowercase()

            hostname in ALLOWED_HOSTS
        } catch (_: Exception) {
            false
        }
    }
}
