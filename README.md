# opensuite-mcp

A Model Context Protocol (MCP) server running inside [Open Suite](https://github.com/scottsturrock/open-suite), the open-source intercepting proxy and web app security testing suite. This is a full port of the [Burp MCP extension](https://github.com/PortSwigger/mcp-server): the same tool names, argument shapes and result formats, so an MCP client written against the Burp server works unchanged against Open Suite.

## What it gives an MCP client

34 tools over the suite's data and UI:

- **HTTP**: `send_http1_request`, `send_http2_request` (real requests through the suite's HTTP client)
- **History and data**: `get_proxy_http_history(_regex)`, `get_proxy_http_history_latest`, `get_site_map`, `get_organizer_items(_regex)`, `get_proxy_websocket_history(_regex)`
- **Scanner**: `get_scanner_issues`, `active_scan_url`, `crawl_url`
- **Collaborator (OOB)**: `generate_collaborator_payload`, `get_collaborator_interactions` (Interactsh-backed)
- **UI automation**: `create_repeater_tab`, `create_repeater_tab_http2`, `send_to_intruder`, `repeater_send`, `repeater_read`, `repeater_rename`, `swing_dump`, `get/set_active_editor_contents`
- **Configuration**: `output_project_options`, `output_user_options`, `set_project_options`, `set_user_options`
- **Proxy control**: `set_proxy_intercept_state`
- **Utilities**: `url_encode`, `url_decode`, `base64_encode`, `base64_decode`, `generate_random_string`

Security behaviour matches the Burp extension: optional per-request and per-data-access approval dialogs with an auto-approve target list (host, host:port, `*.domain`), credential filtering on config exports, DNS-rebinding and browser-request blocking on the server endpoint.

## Requirements

- [Open Suite](https://github.com/scottsturrock/open-suite) (built from source; it targets Java 25+)
- JDK 21+ for building the extension
- An Open Suite checkout with its classes compiled, e.g. at `../open-suite`:

```
cd open-suite
javac -d build/classes -cp "lib/*:build/classes" $(find src -name '*.java')
```

## Building

```
./gradlew shadowJar
cp build/libs/opensuite-mcp-all-*.jar dist/opensuite-mcp-all.jar
```

The build compiles against the suite's classes (path set in `build.gradle.kts` as `openSuiteDir`) but never packs them into the jar; at run time the suite's extension class loader provides them. Keep the suite pointed at the `dist/` copy rather than `build/libs/` so rebuilding never mutates a jar the suite has open.

## Installing

Either through the UI (Extensions > Installed > Add, pick the jar, type Java), or by listing it in `~/.opensuite/extensions.tsv` so it loads at startup:

```
Java	/path/to/opensuite-mcp/dist/opensuite-mcp-all.jar	true
```

An "mcp" tab appears in the suite with the server controls: run toggle, host and port (default `127.0.0.1:9876`), approval prompts, credential filtering and the auto-approve target list. Configuration persists in the suite's settings store under `mcp.*` keys.

## Connecting an MCP client

The server speaks MCP over SSE at `http://127.0.0.1:9876/` (streamable endpoint at the root; open the SSE stream first, then POST JSON-RPC with the `sessionId` it grants). Any MCP client that supports SSE transport can drive it; the tools listed by `tools/list` are the contract.

## Differences from the Burp version

- No `set_task_execution_engine_state` (Open Suite has no task execution engine).
- `output/set_project_options` and `output/set_user_options` operate on the suite's flat settings store rather than Burp's structured config schema: the export is every settings key as JSON, and the import applies a flat JSON object (a `null` value removes a key). There is no project/user split, but both tool names exist so clients port unchanged.
- Collaborator payloads are Interactsh-based; `get_collaborator_interactions` matches by the payload nonce the same way the suite's own checks do.

## Development

```
./gradlew test
```

Unit tests exercise tool registration (34 tools) and live handler calls against a real `SuiteContext` — encode/decode round trips, random string generation, config write/remove/toggle behaviour.

## Credits

Fork of and full port from [PortSwigger's mcp-server](https://github.com/PortSwigger/mcp-server) (the "Burp MCP for IBM BOB" unrestricted fork), re-targeted from the Montoya extension API to Open Suite's `opensuite.core.ToolModule` contract.
