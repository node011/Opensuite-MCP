package opensuitemcp.schema

import kotlinx.serialization.Serializable
import opensuite.core.HttpMessage
import opensuite.core.Issue
import opensuite.core.LogEntry
import opensuite.core.WebSocketMessage
import opensuite.oast.Interaction

/**
 * The wire shapes of every MCP tool result. They deliberately match the Burp
 * extension's, so an MCP client written against one works unchanged against
 * the other.
 */

fun LogEntry.toSerializableForm(): HttpRequestResponse {
    return HttpRequestResponse(
        request = request()?.let { BytesStr.of(it) } ?: "<no request>",
        response = response()?.let { BytesStr.of(it) } ?: "<no response>",
        notes = notes()
    )
}

fun Issue.toSerializableForm(): IssueDetails {
    return IssueDetails(
        name = title(),
        detail = detail(),
        remediation = remediation(),
        httpService = service()?.let {
            HttpService(host = it.host(), port = it.port(), secure = it.secure())
        },
        baseUrl = service()?.url(),
        severity = when (severity()) {
            Issue.Severity.HIGH -> AuditIssueSeverity.HIGH
            Issue.Severity.MEDIUM -> AuditIssueSeverity.MEDIUM
            Issue.Severity.LOW -> AuditIssueSeverity.LOW
            Issue.Severity.INFORMATION -> AuditIssueSeverity.INFORMATION
            null -> AuditIssueSeverity.INFORMATION
        },
        confidence = when (confidence()) {
            Issue.Confidence.CERTAIN -> AuditIssueConfidence.CERTAIN
            Issue.Confidence.FIRM -> AuditIssueConfidence.FIRM
            Issue.Confidence.TENTATIVE -> AuditIssueConfidence.TENTATIVE
            null -> AuditIssueConfidence.TENTATIVE
        },
        requestResponses = buildList {
            if (request() != null || response() != null) {
                add(
                    HttpRequestResponse(
                        request = request()?.let { BytesStr.of(it) },
                        response = response()?.let { BytesStr.of(it) },
                        notes = ""
                    )
                )
            }
        },
        collaboratorInteractions = emptyList(),
        definition = AuditIssueDefinition(
            id = "module-" + moduleId(),
            background = background(),
            remediation = remediation(),
            typeIndex = 0,
        )
    )
}

fun opensuite.organizer.OrganizerItem.toSerializableForm(): OrganizerItemDetails {
    return OrganizerItemDetails(
        id = (time % Int.MAX_VALUE).toInt(),
        status = statusLabel(),
        request = request?.let { BytesStr.of(it) } ?: "<no request>",
        response = response?.let { BytesStr.of(it) } ?: "<no response>",
        notes = notes
    )
}

fun opensuite.core.WebSocketMessage.toSerializableForm(): WsMessage {
    return WsMessage(
        payload = text() ?: "<no payload>",
        direction =
            if (direction == opensuite.core.WebSocketMessage.Direction.C2S)
                WebSocketMessageDirection.CLIENT_TO_SERVER
            else
                WebSocketMessageDirection.SERVER_TO_CLIENT,
        notes = ""
    )
}

fun Interaction.toSerializableForm(): CollaboratorInteractionDetails {
    return CollaboratorInteractionDetails(
        id = fullId(),
        type = protocol()?.uppercase() ?: "UNKNOWN",
        timestamp = timestamp(),
        clientIp = remoteAddress() ?: "",
        clientPort = 0,
        customData = null,
        dnsDetails = if (isDns) CollaboratorDnsDetails(queryType = queryType() ?: "") else null,
        httpDetails = if (isHttp) CollaboratorHttpDetails(
            protocol = "HTTP",
            request = rawRequest(),
            response = rawResponse()
        ) else null,
        smtpDetails = if (isSmtp) CollaboratorSmtpDetails(
            protocol = "SMTP",
            conversation = rawRequest()
        ) else null
    )
}

/** HttpMessage to text losslessly (the suite's own ISO-8859-1 convention). */
private object BytesStr {
    fun of(m: HttpMessage): String = String(m.raw(), Charsets.ISO_8859_1)
}

@Serializable
data class IssueDetails(
    val name: String?,
    val detail: String?,
    val remediation: String?,
    val httpService: HttpService?,
    val baseUrl: String?,
    val severity: AuditIssueSeverity,
    val confidence: AuditIssueConfidence,
    val requestResponses: List<HttpRequestResponse>,
    val collaboratorInteractions: List<Interaction0>,
    val definition: AuditIssueDefinition
)

@Serializable
data class HttpService(
    val host: String,
    val port: Int,
    val secure: Boolean
)

@Serializable
enum class AuditIssueSeverity {
    HIGH,
    MEDIUM,
    LOW,
    INFORMATION,
    FALSE_POSITIVE;
}

@Serializable
enum class AuditIssueConfidence {
    CERTAIN,
    FIRM,
    TENTATIVE
}

@Serializable
data class HttpRequestResponse(
    val request: String?,
    val response: String?,
    val notes: String?
)

@Serializable
data class OrganizerItemDetails(
    val id: Int,
    val status: String,
    val request: String?,
    val response: String?,
    val notes: String?
)

@Serializable
data class Interaction0(
    val interactionId: String,
    val timestamp: String
)

@Serializable
data class AuditIssueDefinition(
    val id: String,
    val background: String?,
    val remediation: String?,
    val typeIndex: Int
)


@Serializable
enum class WebSocketMessageDirection {
    CLIENT_TO_SERVER,
    SERVER_TO_CLIENT
}

@Serializable
data class WsMessage(
    val payload: String?,
    val direction: WebSocketMessageDirection,
    val notes: String?
)

@Serializable
data class CollaboratorInteractionDetails(
    val id: String,
    val type: String,
    val timestamp: String,
    val clientIp: String,
    val clientPort: Int,
    val customData: String?,
    val dnsDetails: CollaboratorDnsDetails?,
    val httpDetails: CollaboratorHttpDetails?,
    val smtpDetails: CollaboratorSmtpDetails?
)

@Serializable
data class CollaboratorDnsDetails(
    val queryType: String
)

@Serializable
data class CollaboratorHttpDetails(
    val protocol: String,
    val request: String?,
    val response: String?
)

@Serializable
data class CollaboratorSmtpDetails(
    val protocol: String,
    val conversation: String
)
