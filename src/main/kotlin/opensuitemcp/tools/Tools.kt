package opensuitemcp.tools

import opensuite.core.Bytes
import opensuite.core.Http2Client
import opensuite.core.HttpClient
import opensuite.core.HttpMessage
import opensuite.core.HttpService
import opensuite.core.LogEntry
import opensuite.core.SuiteContext
import io.modelcontextprotocol.kotlin.sdk.server.Server
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import opensuitemcp.config.McpConfig
import opensuitemcp.schema.toSerializableForm
import opensuitemcp.security.DataAccessSecurity
import opensuitemcp.security.DataAccessType
import opensuitemcp.security.HttpRequestSecurity
import opensuitemcp.security.filterConfigCredentials
import java.awt.Component
import java.awt.Container
import java.awt.KeyboardFocusManager
import java.util.Base64
import java.util.regex.Pattern
import javax.swing.JButton
import javax.swing.JTabbedPane
import javax.swing.JTextArea
import javax.swing.SwingUtilities
import javax.swing.text.JTextComponent

private suspend fun checkDataAccessOrDeny(
    accessType: DataAccessType, config: McpConfig, ctx: SuiteContext, logMessage: String
): Boolean {
    val allowed = DataAccessSecurity.checkDataAccessPermission(accessType, config)
    if (!allowed) {
        ctx.alert("mcp", "MCP $logMessage access denied")
        return false
    }
    return true
}

// UNRESTRICTED FORK: per-call truncation control. null -> default 5000; <=0 -> no truncation.
private fun truncateTo(serialized: String, maxLength: Int?): String {
    val limit = maxLength ?: 5000
    return if (limit > 0 && serialized.length > limit) {
        serialized.substring(0, limit) + "... (truncated)"
    } else {
        serialized
    }
}

/**
 * Serialises a pseudo-header + header map into an HTTP/1.1-shaped prelude the
 * suite's HTTP/2 path can consume, with the same pseudo-header ordering and
 * case handling as the Burp version.
 */
private fun buildHttp2RequestText(
    pseudoHeaders: Map<String, String>, headers: Map<String, String>
): String {
    val orderedPseudoHeaderNames = listOf(":scheme", ":method", ":path", ":authority")

    val fixedPseudoHeaders = LinkedHashMap<String, String>().apply {
        orderedPseudoHeaderNames.forEach { name ->
            val value = pseudoHeaders[name.removePrefix(":")] ?: pseudoHeaders[name]
            if (value != null) {
                put(name, value)
            }
        }

        pseudoHeaders.forEach { (key, value) ->
            val properKey = if (key.startsWith(":")) key else ":$key"
            if (!containsKey(properKey)) {
                put(properKey, value)
            }
        }
    }

    return buildString {
        fixedPseudoHeaders.forEach { (key, value) -> appendLine("$key: $value") }
        headers.forEach { (key, value) -> appendLine("$key: $value") }
    }
}

/**
 * Normalizes HTTP request line endings from MCP clients.
 *
 * MCP clients (e.g. Claude Code) often emit `\r\n` as the 4-character literal
 * sequence backslash-r-backslash-n in JSON tool parameters rather than actual
 * CR (0x0D) + LF (0x0A) bytes. The resulting text parses as a single line,
 * which strict servers (e.g. Apache-Coyote) reject with 400 Bad Request.
 *
 * Normalization is applied only to the request prelude (request line and
 * headers, up to and including the first blank line). The body is preserved
 * verbatim so that legitimate escape sequences in bodies — e.g. `\n` inside a
 * JSON string literal — and binary payloads remain byte-exact. If no blank
 * line is present, the entire content is treated as prelude.
 */
internal fun normalizeHttpContent(content: String): String {
    val preludeEnd = findPreludeEnd(content) ?: return normalizePrelude(content)
    return normalizePrelude(content.substring(0, preludeEnd)) + content.substring(preludeEnd)
}

private val BLANK_LINE_MARKERS = listOf(
    "\r\n\r\n",         // actual CRLF blank line
    "\n\n",              // actual LF blank line
    "\\r\\n\\r\\n",     // literal CRLF blank line
    "\\n\\n",            // literal LF blank line
)

private fun findPreludeEnd(content: String): Int? {
    var bestStart = -1
    var bestLen = 0
    for (marker in BLANK_LINE_MARKERS) {
        val idx = content.indexOf(marker)
        if (idx >= 0 && (bestStart < 0 || idx < bestStart)) {
            bestStart = idx
            bestLen = marker.length
        }
    }
    return if (bestStart < 0) null else bestStart + bestLen
}

private fun normalizePrelude(prelude: String): String = prelude
    .replace("\\r\\n", "\n")   // Literal \r\n escape sequences → LF
    .replace("\\n", "\n")      // Remaining literal \n → LF
    .replace("\\r", "")        // Remaining literal \r → remove
    .replace("\r", "")          // Actual CR → remove
    .replace("\n", "\r\n")      // All LF → proper CRLF

/** The suite's HTTP history as proxy history. */
private fun proxyHistory(ctx: SuiteContext): List<LogEntry> = ctx.store().all()

/** The suite's tab whose name matches, or null. */
private fun toolModule(ctx: SuiteContext, name: String): Any? =
    ctx.tools().firstOrNull { it.name().equals(name, ignoreCase = true) }


fun Server.registerTools(ctx: SuiteContext, config: McpConfig) {

    mcpTool<SendHttp1Request>("Issues an HTTP/1.1 request and returns the response.") {
        val allowed = HttpRequestSecurity.checkHttpRequestPermission(targetHostname, targetPort, config, content)
        if (!allowed) {
            ctx.alert("mcp", "MCP HTTP request denied: $targetHostname:$targetPort")
            return@mcpTool "Send HTTP request denied by Open Suite"
        }

        ctx.alert("mcp", "MCP HTTP/1.1 request: $targetHostname:$targetPort")

        val fixedContent = normalizeHttpContent(content)

        val svc = HttpService(targetHostname, targetPort, usesHttps)
        val request = HttpMessage(Bytes.bytes(fixedContent))
        val opts = HttpClient.Options().apply { updateContentLength = true }
        val result = HttpClient().send(svc, request, opts)

        result.response?.let { String(it.raw(), Charsets.ISO_8859_1) } ?: "<no response>"
    }

    mcpTool<SendHttp2Request>("Issues an HTTP/2 request and returns the response. Do NOT pass headers to the body parameter.") {
        val http2RequestDisplay = buildString {
            pseudoHeaders.forEach { (key, value) ->
                val headerName = if (key.startsWith(":")) key else ":$key"
                appendLine("$headerName: $value")
            }
            headers.forEach { (key, value) ->
                appendLine("$key: $value")
            }
            if (requestBody.isNotBlank()) {
                appendLine()
                append(requestBody)
            }
        }

        val allowed = HttpRequestSecurity.checkHttpRequestPermission(targetHostname, targetPort, config, http2RequestDisplay)
        if (!allowed) {
            ctx.alert("mcp", "MCP HTTP request denied: $targetHostname:$targetPort")
            return@mcpTool "Send HTTP request denied by Open Suite"
        }

        ctx.alert("mcp", "MCP HTTP/2 request: $targetHostname:$targetPort")

        // The suite's HTTP/2 path takes an HTTP/1.1-shaped message with
        // pseudo-headers carried as ordinary headers; HPACK and framing are
        // the JDK client's.
        val text = buildHttp2RequestText(pseudoHeaders, headers) + "\r\n" + requestBody
        val svc = HttpService(targetHostname, targetPort, usesHttps)
        val request = HttpMessage(Bytes.bytes(text))
        val opts = HttpClient.Options().apply { mode = opensuite.core.HttpMode.HTTP_2 }
        val result = HttpClient().send(svc, request, opts)

        result.response?.let { String(it.raw(), Charsets.ISO_8859_1) } ?: "<no response>"
    }

    mcpTool<CreateRepeaterTab>("Creates an HTTP/1.1 Repeater tab with the specified raw HTTP request and optional tab name. Make sure to use carriage returns appropriately. Prefer create_repeater_tab_http2 for modern web targets that speak HTTP/2.") {
        val fixedContent = normalizeHttpContent(content)
        val svc = HttpService(targetHostname, targetPort, usesHttps)
        val request = HttpMessage(Bytes.bytes(fixedContent))
        ctx.sendTo("repeater", svc, request, null, tabName)
        tabName ?: "Repeater tab created"
    }

    mcpTool<CreateRepeaterTabHttp2>("Creates an HTTP/2 Repeater tab with the specified HTTP/2 request and optional tab name. Use this by default for modern web targets. Do NOT pass headers to the body parameter.") {
        val text = buildHttp2RequestText(pseudoHeaders, headers) + "\r\n" + requestBody
        val svc = HttpService(targetHostname, targetPort, usesHttps)
        val request = HttpMessage(Bytes.bytes(text))
        ctx.sendTo("repeater", svc, request, null, tabName)
        tabName ?: "Repeater tab created"
    }

    mcpTool<SendToIntruder>("Sends an HTTP request to Intruder with the specified HTTP request and optional tab name. Make sure to use carriage returns appropriately.") {
        val fixedContent = normalizeHttpContent(content)
        val svc = HttpService(targetHostname, targetPort, usesHttps)
        val request = HttpMessage(Bytes.bytes(fixedContent))
        ctx.sendTo("intruder", svc, request, null, tabName)
        tabName ?: "Sent to Intruder"
    }

    mcpTool<UrlEncode>("URL encodes the input string") {
        java.net.URLEncoder.encode(content, Charsets.UTF_8)
    }

    mcpTool<UrlDecode>("URL decodes the input string") {
        java.net.URLDecoder.decode(content, Charsets.UTF_8)
    }

    mcpTool<Base64Encode>("Base64 encodes the input string") {
        Base64.getEncoder().encodeToString(content.toByteArray(Charsets.UTF_8))
    }

    mcpTool<Base64Decode>("Base64 decodes the input string") {
        String(Base64.getDecoder().decode(content), Charsets.UTF_8)
    }

    mcpTool<GenerateRandomString>("Generates a random string of specified length and character set") {
        // Hoist: inside buildString, 'length' resolves to StringBuilder.length
        // (0 on an empty builder), not this tool's parameter.
        val requestedLength = length
        val chars = characterSet
        val random = java.security.SecureRandom()
        buildString {
            repeat(requestedLength) {
                append(chars[random.nextInt(chars.length)])
            }
        }
    }

    mcpPaginatedTool<GetScannerIssues>("Displays information about issues identified by the scanner") {
        ctx.issues().asSequence().map { Json.encodeToString(it.toSerializableForm()) }
    }

    mcpPaginatedTool<GetProxyHttpHistory>("Displays items within the proxy HTTP history") {
        if (!checkDataAccessOrDeny(DataAccessType.HTTP_HISTORY, config, ctx, "HTTP history")) {
            return@mcpPaginatedTool sequenceOf("HTTP history access denied by Open Suite")
        }

        proxyHistory(ctx).asSequence().map { truncateTo(Json.encodeToString(it.toSerializableForm()), null) }
    }

    mcpPaginatedTool<GetProxyHttpHistoryRegex>("Displays items matching a specified regex within the proxy HTTP history") {
        if (!checkDataAccessOrDeny(DataAccessType.HTTP_HISTORY, config, ctx, "HTTP history")) {
            return@mcpPaginatedTool sequenceOf("HTTP history access denied by Open Suite")
        }

        val compiledRegex = Pattern.compile(regex)
        proxyHistory(ctx).asSequence().filter { e ->
            compiledRegex.matcher(e.request()?.let { r -> String(r.raw(), Charsets.ISO_8859_1) } ?: "").find() ||
                    compiledRegex.matcher(e.response()?.let { r -> String(r.raw(), Charsets.ISO_8859_1) } ?: "").find()
        }.map { truncateTo(Json.encodeToString(it.toSerializableForm()), null) }
    }

    mcpPaginatedTool<GetOrganizerItems>("Displays items within the Organizer tab") {
        if (!checkDataAccessOrDeny(DataAccessType.ORGANIZER, config, ctx, "Organizer")) {
            return@mcpPaginatedTool sequenceOf("Organizer access denied by Open Suite")
        }

        ctx.organizer().all().asSequence().map { truncateTo(Json.encodeToString(it.toSerializableForm()), null) }
    }

    mcpPaginatedTool<GetOrganizerItemsRegex>("Displays items matching a specified regex within the Organizer tab") {
        if (!checkDataAccessOrDeny(DataAccessType.ORGANIZER, config, ctx, "Organizer")) {
            return@mcpPaginatedTool sequenceOf("Organizer access denied by Open Suite")
        }

        val compiledRegex = Pattern.compile(regex)
        ctx.organizer().all().asSequence().filter { item ->
            val req = item.request?.let { String(it.raw(), Charsets.ISO_8859_1) } ?: ""
            val resp = item.response?.let { String(it.raw(), Charsets.ISO_8859_1) } ?: ""
            compiledRegex.matcher(req).find() || compiledRegex.matcher(resp).find()
        }.map { truncateTo(Json.encodeToString(it.toSerializableForm()), null) }
    }

    mcpPaginatedTool<GetProxyWebsocketHistory>("Displays items within the proxy WebSocket history") {
        if (!checkDataAccessOrDeny(DataAccessType.WEBSOCKET_HISTORY, config, ctx, "WebSocket history")) {
            return@mcpPaginatedTool sequenceOf("WebSocket history access denied by Open Suite")
        }

        ctx.wsStore().all().asSequence().map { truncateTo(Json.encodeToString(it.toSerializableForm()), null) }
    }

    mcpPaginatedTool<GetProxyWebsocketHistoryRegex>("Displays items matching a specified regex within the proxy WebSocket history") {
        if (!checkDataAccessOrDeny(DataAccessType.WEBSOCKET_HISTORY, config, ctx, "WebSocket history")) {
            return@mcpPaginatedTool sequenceOf("WebSocket history access denied by Open Suite")
        }

        val compiledRegex = Pattern.compile(regex)
        ctx.wsStore().all().asSequence().filter { m ->
            compiledRegex.matcher(m.text() ?: "").find()
        }.map { truncateTo(Json.encodeToString(it.toSerializableForm()), null) }
    }

    mcpTool<SetProxyInterceptState>("Enables or disables Open Suite Proxy Intercept") {
        val proxyTool = toolModule(ctx, "proxy")
        val server = proxyTool?.let {
            runCatching {
                val method = it.javaClass.getMethod("server")
                method.invoke(it) as? opensuite.proxy.ProxyServer
            }.getOrNull()
        }
        if (server == null) {
            return@mcpTool "Proxy tool not available"
        }

        // interceptingEnabled is a public volatile field, not a bean property;
        // Kotlin cannot synthesise a setter, so set the field directly.
        opensuite.proxy.ProxyServer::class.java.getField("interceptingEnabled").setBoolean(server, intercepting)

        "Intercept has been ${if (intercepting) "enabled" else "disabled"}"
    }

    mcpTool("get_active_editor_contents", "Outputs the contents of the user's active message editor") {
        getActiveEditor()?.let { editor -> onEdt { editor.text } } ?: "<No active editor>"
    }

    mcpTool<SetActiveEditorContents>("Sets the content of the user's active message editor") {
        val editor = getActiveEditor() ?: return@mcpTool "<No active editor>"

        onEdt {
            if (!editor.isEditable) {
                return@onEdt "<Current editor is not editable>"
            }

            editor.text = text
            "Editor text has been set"
        }
    }

    // ---------------------------------------------------------------------
    // UNRESTRICTED FORK additions
    // ---------------------------------------------------------------------

    mcpPaginatedTool<GetProxyHttpHistoryLatest>(
        "Displays proxy HTTP history NEWEST-FIRST (offset 0 = the most recent request). " +
                "Optional 'regex' filters items by content; optional 'maxLength' overrides per-item truncation " +
                "(<=0 disables truncation, default 5000). Prefer this over get_proxy_http_history to read the LATEST captured traffic."
    ) {
        if (!checkDataAccessOrDeny(DataAccessType.HTTP_HISTORY, config, ctx, "HTTP history")) {
            return@mcpPaginatedTool sequenceOf("HTTP history access denied by Open Suite")
        }

        val cap = maxLength
        val rx = regex
        val history = if (rx != null) {
            val compiledRegex = Pattern.compile(rx)
            proxyHistory(ctx).filter { e ->
                compiledRegex.matcher(e.request()?.let { r -> String(r.raw(), Charsets.ISO_8859_1) } ?: "" ).find() ||
                        compiledRegex.matcher(e.response()?.let { r -> String(r.raw(), Charsets.ISO_8859_1) } ?: "").find()
            }
        } else {
            proxyHistory(ctx)
        }

        history.asReversed().asSequence().map { truncateTo(Json.encodeToString(it.toSerializableForm()), cap) }
    }

    mcpPaginatedTool<GetSiteMap>(
        "Displays entries from the site map (the discovered URL/endpoint inventory, including spidered URLs that have no response yet). " +
                "Optional 'host' filters by host substring; optional 'regex' filters by request+response content; optional 'maxLength' controls truncation. " +
                "Use this to map the target's attack surface."
    ) {
        if (!checkDataAccessOrDeny(DataAccessType.HTTP_HISTORY, config, ctx, "site map")) {
            return@mcpPaginatedTool sequenceOf("Site map access denied by Open Suite")
        }


        val cap = maxLength
        val hostFilter = host
        val compiledRegex = regex?.let { Pattern.compile(it) }

        proxyHistory(ctx).asSequence()
            .filter { e ->
                hostFilter == null || e.service().host().contains(hostFilter, ignoreCase = true)
            }
            .filter { e ->
                compiledRegex == null || run {
                    val req = e.request()?.let { String(it.raw(), Charsets.ISO_8859_1) } ?: ""
                    val resp = e.response()?.let { String(it.raw(), Charsets.ISO_8859_1) } ?: ""
                    compiledRegex.matcher(req).find() || compiledRegex.matcher(resp).find()
                }
            }
            .map { it.toSerializableForm() }
            .map { truncateTo(Json.encodeToString(it), cap) }
    }

    mcpTool<ActiveScanUrl>(
        "Starts an active audit (active scan) of a single URL. Poll get_scanner_issues to read findings as they appear."
    ) {
        if (!ctx.canScan()) {
            return@mcpTool "No scanner is available in this session"
        }
        ctx.launchScan(url, true)
        ctx.alert("mcp", "MCP active scan started for $url")
        "Active audit started for $url. Use get_scanner_issues to read findings."
    }

    mcpTool<CrawlUrl>(
        "Starts a crawl (spider) from one or more seed URLs to discover content."
    ) {
        if (!ctx.canScan()) {
            return@mcpTool "No scanner is available in this session"
        }
        seedUrls.forEach { ctx.launchScan(it, false) }
        ctx.alert("mcp", "MCP crawl started for ${seedUrls.joinToString()}")
        "Crawl started for ${seedUrls.size} seed URL(s)."
    }

    mcpTool<GenerateCollaboratorPayload>(
        "Generates a Collaborator payload URL for out-of-band (OOB) testing. " +
        "Inject this payload into requests to detect server-side interactions (DNS lookups, HTTP requests, SMTP). " +
        "Use get_collaborator_interactions with the returned payloadId to check for interactions."
    ) {
        ctx.alert("mcp", "MCP generating Collaborator payload${customData?.let { " with custom data" } ?: ""}")

        val collab = ctx.collaborator()
        if (!collab.isRunning) {
            collab.start()?.let { why ->
                return@mcpTool "Collaborator is not available: $why"
            }
        }

        val payload = collab.payloadUrl()
            ?: return@mcpTool "Collaborator is not running; cannot generate a payload"

        "Payload: $payload\nPayload ID: ${collab.correlationId()}\nCollaborator server: ${collab.serverUrl()}"
    }

    mcpTool<GetCollaboratorInteractions>(
        "Polls the Collaborator for out-of-band interactions (DNS, HTTP, SMTP). " +
        "Optionally filter by payloadId from generate_collaborator_payload. " +
        "Returns interaction details including type, timestamp, client IP, and protocol-specific data."
    ) {
        ctx.alert("mcp", "MCP polling Collaborator interactions${payloadId?.let { " for payload: $it" } ?: ""}")

        val collab = ctx.collaborator()
        if (!collab.isRunning) {
            return@mcpTool "Collaborator is not running"
        }

        val interactions = if (payloadId != null) {
            // The suite matches by the per-probe nonce: the part of the
            // contacted hostname after the shared correlation id.
            collab.interactionsFor(payloadId.removePrefix(collab.correlationId()))
        } else {
            collab.interactions()
        }

        if (interactions.isEmpty()) {
            "No interactions detected"
        } else {
            interactions.joinToString("\n\n") {
                Json.encodeToString(it.toSerializableForm())
            }
        }
    }

    mcpTool("output_project_options", "Outputs current project-level configuration in JSON format. You can use this to determine the schema for available config options.") {
        val json = opensuitemcp.tools.exportOptionsJson(ctx, project = true)
        if (config.filterConfigCredentials) {
            filterConfigCredentials(json)
        } else {
            json
        }
    }

    mcpTool("output_user_options", "Outputs current user-level configuration in JSON format. You can use this to determine the schema for available config options.") {
        val json = opensuitemcp.tools.exportOptionsJson(ctx, project = false)
        if (config.filterConfigCredentials) {
            filterConfigCredentials(json)
        } else {
            json
        }
    }

    mcpTool<SetProjectOptions>("Sets project-level configuration in JSON format. This will be merged with existing configuration. Make sure to export before doing this, so you know the schema is. The JSON is a flat object of settings keys to string values; a null value removes the key.") {
        if (!config.configEditingTooling) {
            return@mcpTool "User has disabled configuration editing. They can enable it in the MCP tab by selecting 'Enable tools that can edit your config'"
        }

        ctx.alert("mcp", "Setting project-level configuration")
        val applied = importOptionsJson(ctx, json)
        "Project configuration has been applied ($applied settings changed)"
    }

    mcpTool<SetUserOptions>("Sets user-level configuration in JSON format. This will be merged with existing configuration. Make sure to export before doing this, so you know the schema is. The JSON is a flat object of settings keys to string values; a null value removes the key.") {
        if (!config.configEditingTooling) {
            return@mcpTool "User has disabled configuration editing. They can enable it in the MCP tab by selecting 'Enable tools that can edit your config'"
        }

        ctx.alert("mcp", "Setting user-level configuration")
        val applied = importOptionsJson(ctx, json)
        "User configuration has been applied ($applied settings changed)"
    }

    // ---- Suite UI automation (Swing tree; the same best-effort approach) ----

    mcpTool<SwingDump>(
        "Diagnostic: dumps the suite's Swing component tree (class names, button labels, tab titles, editor text lengths). Use to map the UI for Repeater automation."
    ) {
        val sb = StringBuilder()
        onEdt {
            val frame = ctx.frame() ?: return@onEdt
            dumpSwingTree(frame, 0, sb, maxDepth ?: 22, showingOnly ?: false)
        }
        truncateTo(sb.toString(), maxLength ?: 18000).ifEmpty { "No Swing tree available" }
    }

    mcpTool<RepeaterSend>(
        "Drives the Repeater: selects the Repeater tab (and named sub-tab if given), then clicks a button. Target it by 'buttonIndex' (position in the showing+enabled inventory, most reliable for unlabeled Send buttons) or 'buttonLabel' (text/tooltip/accessible-name substring). With no target it inventories every showing+enabled button (with screen bounds) so the right one can be picked."
    ) {
        onEdt {
            val frame = ctx.frame() ?: return@onEdt "No suite frame available"
            val repeaterRoot = findRepeaterRoot(frame) ?: return@onEdt "Could not locate the Repeater tab"
            tabName?.let { selectRepeaterSubTab(repeaterRoot, it) }
            val buttons = allComponents(repeaterRoot).filterIsInstance<JButton>()
                .filter { it.isShowing && it.isEnabled }
                .toList()
            fun desc(i: Int, b: JButton): String {
                val pt = runCatching { b.locationOnScreen }.getOrNull()
                return "#$i[text='${b.text}' tip='${b.toolTipText}' acc='${accName(b)}' cmd='${b.actionCommand}' cls=${b.javaClass.simpleName} @${pt?.x},${pt?.y} ${b.width}x${b.height}]"
            }
            val target: JButton? = when {
                buttonIndex != null -> buttons.getOrNull(buttonIndex)
                buttonLabel != null -> buttons.firstOrNull { buttonSignature(it).contains(buttonLabel.lowercase()) }
                else -> buttons.firstOrNull { buttonSignature(it).contains("send") }
            }
            if (target == null) {
                return@onEdt "No target (buttonIndex=$buttonIndex, buttonLabel=$buttonLabel). Showing buttons → " +
                        buttons.mapIndexed { i, b -> desc(i, b) }.joinToString("; ")
            }
            target.doClick()
            "Clicked ${desc(buttons.indexOf(target), target)} in Repeater"
        }
    }

    mcpTool<RepeaterRead>(
        "Reads the visible message editors of the active Repeater sub-tab (best-effort scrape of request/response panes), leftmost-first. Call shortly after repeater_send."
    ) {
        onEdt {
            val frame = ctx.frame() ?: return@onEdt "No suite frame available"
            val repeaterRoot = findRepeaterRoot(frame) ?: return@onEdt "Could not locate the Repeater tab"
            val editors = allComponents(repeaterRoot).filterIsInstance<JTextComponent>()
                .filter { it.isShowing && (it.document?.length ?: 0) > 0 }
                .sortedBy { runCatching { it.locationOnScreen.x }.getOrDefault(0) }
                .toList()
            if (editors.isEmpty()) return@onEdt "<no readable editor text in the active Repeater tab>"
            editors.mapIndexed { i, e ->
                val x = runCatching { e.locationOnScreen.x }.getOrDefault(-1)
                "--- pane#$i (screenX=$x, len=${e.document.length}) ---\n${e.text}"
            }.joinToString("\n\n").let { truncateTo(it, maxLength ?: 8000) }
        }
    }

    mcpTool<RepeaterRename>(
        "Renames a Repeater sub-tab (matched by current title substring) to a new title."
    ) {
        onEdt {
            val frame = ctx.frame() ?: return@onEdt "No suite frame available"
            val repeaterRoot = findRepeaterRoot(frame) ?: return@onEdt "Could not locate the Repeater tab"
            val subTabbed = allComponents(repeaterRoot).filterIsInstance<JTabbedPane>()
                .firstOrNull { tp -> (0 until tp.tabCount).any { (tp.getTitleAt(it) ?: "").contains(fromName) } }
                ?: return@onEdt "No Repeater sub-tab title matching '$fromName'"
            val i = (0 until subTabbed.tabCount).first { (subTabbed.getTitleAt(it) ?: "").contains(fromName) }
            subTabbed.setTitleAt(i, toName)
            "Renamed Repeater tab '$fromName' -> '$toName'"
        }
    }
}

/**
 * The suite's settings store is flat string keys, not a versioned schema, so
 * the options export is the keys and values the suite holds, as JSON.
 */
internal fun exportOptionsJson(ctx: SuiteContext, project: Boolean): String {
    return try {
        val settings = ctx.settings()
        val sb = StringBuilder()
        sb.append("{")
        val keys = settings.keys().sorted()
        var first = true
        for (key in keys) {
            if (first) first = false else sb.append(",")
            val value = settings.get(key, "")
            sb.append(Json.encodeToString(key)).append(":").append(Json.encodeToString(value))
        }
        sb.append("}")
        sb.toString()
    } catch (e: Exception) {
        """{"error":"failed to export settings"}"""
    }
}

/**
 * Applies a flat JSON object of settings keys to the suite's settings store:
 * string values are written, a null removes the key, and anything else is
 * stringified. Returns how many keys changed. Unknown keys are accepted —
 * the store is schemaless and the suite falls back to defaults for them.
 */
internal fun importOptionsJson(ctx: SuiteContext, json: String): Int {
    val settings = ctx.settings()
    val root = Json.parseToJsonElement(json)
    if (root !is kotlinx.serialization.json.JsonObject) {
        throw IllegalArgumentException("configuration must be a JSON object")
    }

    var applied = 0
    for ((key, value) in root) {
        when {
            value is kotlinx.serialization.json.JsonNull -> settings.remove(key)
            value is kotlinx.serialization.json.JsonPrimitive -> settings.set(key, value.content)
            else -> settings.set(key, value.toString())
        }
        applied++
    }
    return applied
}

private fun getActiveEditor(): JTextArea? = onEdt {
    val focusManager = KeyboardFocusManager.getCurrentKeyboardFocusManager()
    val permanentFocusOwner = focusManager.permanentFocusOwner
    val frame = findSuiteFrameAwt()

    val isInSuiteWindow = frame != null && generateSequence(permanentFocusOwner) { it.parent }.any { it == frame }

    if (isInSuiteWindow && permanentFocusOwner is JTextArea) {
        permanentFocusOwner
    } else {
        null
    }
}

private fun findSuiteFrameAwt(): java.awt.Frame? {
    val frames = java.awt.Frame.getFrames()
    return frames.firstOrNull { f -> f.isShowing && (f.title?.contains("Open Suite", ignoreCase = true) ?: false) }
        ?: frames.firstOrNull { it.isShowing }
}

// ---- Swing-tree helpers for Repeater UI automation ----

private fun <T> onEdt(block: () -> T): T {
    if (SwingUtilities.isEventDispatchThread()) return block()
    val holder = arrayOfNulls<Any?>(1)
    SwingUtilities.invokeAndWait { holder[0] = block() }
    @Suppress("UNCHECKED_CAST")
    return holder[0] as T
}

private fun allComponents(root: Component): Sequence<Component> = sequence {
    yield(root)
    if (root is Container) for (child in root.components) yieldAll(allComponents(child))
}

private fun findRepeaterRoot(frame: Component): Component? {
    val topTabbed = allComponents(frame).filterIsInstance<JTabbedPane>()
        .firstOrNull { tp -> (0 until tp.tabCount).any { (tp.getTitleAt(it) ?: "").equals("Repeater", true) } }
        ?: return null
    val idx = (0 until topTabbed.tabCount).first { (topTabbed.getTitleAt(it) ?: "").equals("Repeater", true) }
    topTabbed.selectedIndex = idx
    return topTabbed.getComponentAt(idx)
}

private fun selectRepeaterSubTab(repeaterRoot: Component, name: String) {
    val subTabbed = allComponents(repeaterRoot).filterIsInstance<JTabbedPane>()
        .firstOrNull { tp -> (0 until tp.tabCount).any { (tp.getTitleAt(it) ?: "").contains(name) } } ?: return
    val i = (0 until subTabbed.tabCount).first { j -> (subTabbed.getTitleAt(j) ?: "").contains(name) }
    subTabbed.selectedIndex = i
}

private fun accName(c: Component): String? = runCatching { c.accessibleContext?.accessibleName }.getOrNull()

private fun buttonSignature(b: JButton): String =
    listOfNotNull(b.text, b.toolTipText, accName(b), b.actionCommand).joinToString(" ").lowercase()

private fun dumpSwingTree(c: Component, depth: Int, sb: StringBuilder, maxDepth: Int, showingOnly: Boolean) {
    if (depth > maxDepth) return
    val extra = when (c) {
        is JButton -> " [BTN text='${c.text}' tip='${c.toolTipText}' acc='${accName(c)}' cmd='${c.actionCommand}' en=${c.isEnabled} show=${c.isShowing}]"
        is JTabbedPane -> " [TABS ${(0 until c.tabCount).joinToString("|") { c.getTitleAt(it) ?: "?" }} sel=${c.selectedIndex}]"
        is JTextComponent -> " [EDITOR len=${c.document?.length ?: 0} edit=${c.isEditable} show=${c.isShowing}]"
        else -> ""
    }
    if (extra.isNotEmpty() && (!showingOnly || c.isShowing)) {
        sb.append("·".repeat(depth)).append(c.javaClass.simpleName).append(extra).append('\n')
    }
    if (c is Container) for (child in c.components) dumpSwingTree(child, depth + 1, sb, maxDepth, showingOnly)
}

@Serializable
data class SwingDump(val maxDepth: Int? = null, val maxLength: Int? = null, val showingOnly: Boolean? = null)

@Serializable
data class RepeaterSend(
    val tabName: String? = null,
    val buttonLabel: String? = null,
    val buttonIndex: Int? = null
)

@Serializable
data class RepeaterRead(val maxLength: Int? = null)

@Serializable
data class RepeaterRename(val fromName: String, val toName: String)

interface HttpServiceParams {
    val targetHostname: String
    val targetPort: Int
    val usesHttps: Boolean
}

@Serializable
data class SendHttp1Request(
    val content: String,
    override val targetHostname: String,
    override val targetPort: Int,
    override val usesHttps: Boolean
) : HttpServiceParams

@Serializable
data class SendHttp2Request(
    val pseudoHeaders: Map<String, String>,
    val headers: Map<String, String>,
    val requestBody: String,
    override val targetHostname: String,
    override val targetPort: Int,
    override val usesHttps: Boolean
) : HttpServiceParams

@Serializable
data class CreateRepeaterTab(
    val tabName: String?,
    val content: String,
    override val targetHostname: String,
    override val targetPort: Int,
    override val usesHttps: Boolean
) : HttpServiceParams

@Serializable
data class CreateRepeaterTabHttp2(
    val tabName: String?,
    val pseudoHeaders: Map<String, String>,
    val headers: Map<String, String>,
    val requestBody: String,
    override val targetHostname: String,
    override val targetPort: Int,
    override val usesHttps: Boolean
) : HttpServiceParams

@Serializable
data class SendToIntruder(
    val tabName: String?,
    val content: String,
    override val targetHostname: String,
    override val targetPort: Int,
    override val usesHttps: Boolean
) : HttpServiceParams

@Serializable
data class UrlEncode(val content: String)

@Serializable
data class UrlDecode(val content: String)

@Serializable
data class Base64Encode(val content: String)

@Serializable
data class Base64Decode(val content: String)

@Serializable
data class GenerateRandomString(val length: Int, val characterSet: String)

@Serializable
data class SetActiveEditorContents(val text: String)

@Serializable
data class GenerateCollaboratorPayload(
    val customData: String? = null
)

@Serializable
data class GetCollaboratorInteractions(
    val payloadId: String? = null
)

// UNRESTRICTED FORK param classes

@Serializable
data class GetProxyHttpHistoryLatest(
    override val count: Int,
    override val offset: Int,
    val regex: String? = null,
    val maxLength: Int? = null
) : Paginated

@Serializable
data class GetSiteMap(
    override val count: Int,
    override val offset: Int,
    val host: String? = null,
    val regex: String? = null,
    val maxLength: Int? = null
) : Paginated

@Serializable
data class ActiveScanUrl(val url: String)

@Serializable
data class CrawlUrl(val seedUrls: List<String>)

@Serializable
data class SetProxyInterceptState(val intercepting: Boolean)

@Serializable
data class GetScannerIssues(override val count: Int, override val offset: Int) : Paginated

@Serializable
data class GetProxyHttpHistory(override val count: Int, override val offset: Int) : Paginated

@Serializable
data class GetProxyHttpHistoryRegex(val regex: String, override val count: Int, override val offset: Int) : Paginated

@Serializable
data class GetOrganizerItems(override val count: Int, override val offset: Int) : Paginated

@Serializable
data class GetOrganizerItemsRegex(val regex: String, override val count: Int, override val offset: Int) : Paginated

@Serializable
data class GetProxyWebsocketHistory(override val count: Int, override val offset: Int) : Paginated

@Serializable
data class GetProxyWebsocketHistoryRegex(val regex: String, override val count: Int, override val offset: Int) :
    Paginated

@Serializable
data class SetProjectOptions(val json: String)

@Serializable
data class SetUserOptions(val json: String)
