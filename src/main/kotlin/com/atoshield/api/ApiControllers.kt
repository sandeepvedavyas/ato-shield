package com.atoshield.api

import com.atoshield.account.AccountProtectionService
import com.atoshield.ai.IncidentSummaryService
import com.atoshield.ai.ScamDetectionService
import com.atoshield.audit.AuditService
import com.atoshield.audit.ChainVerification
import com.atoshield.auth.AuthService
import com.atoshield.auth.DealerPrincipal
import com.atoshield.auth.LoginResult
import com.atoshield.auth.RegisteredDealer
import com.atoshield.auth.SessionCookies
import com.atoshield.common.ApiError
import com.atoshield.common.ApiException
import com.atoshield.common.clientIp
import com.atoshield.common.userAgent
import com.atoshield.config.AtoProperties
import com.atoshield.config.SecurityHeadersFilter
import com.atoshield.domain.AuditRecordRepository
import com.atoshield.domain.ListingRepository
import com.atoshield.domain.ListingStatus
import com.atoshield.domain.UserAccountRepository
import com.atoshield.guard.RateGuard
import com.atoshield.internal.ServiceAccountService
import com.atoshield.internal.ServicePrincipal
import com.atoshield.policy.HtmlText
import com.atoshield.market.CatalogItem
import com.atoshield.market.ListingView
import com.atoshield.market.MarketplaceService
import com.atoshield.market.PayoutView
import com.atoshield.market.PriceUpdate
import com.atoshield.stepup.StepUpService
import com.atoshield.webauthn.WebAuthnService
import com.fasterxml.jackson.databind.JsonNode
import jakarta.servlet.http.HttpServletRequest
import jakarta.servlet.http.HttpServletResponse
import jakarta.validation.Valid
import jakarta.validation.constraints.Email
import jakarta.validation.constraints.Max
import jakarta.validation.constraints.Min
import jakarta.validation.constraints.NotBlank
import jakarta.validation.constraints.Pattern
import jakarta.validation.constraints.Size
import org.springframework.data.domain.PageRequest
import org.springframework.http.HttpStatus
import org.springframework.http.ResponseEntity
import org.springframework.security.core.context.SecurityContextHolder
import org.springframework.web.bind.MethodArgumentNotValidException
import org.springframework.web.bind.annotation.ExceptionHandler
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.PathVariable
import org.springframework.web.bind.annotation.PostMapping
import org.springframework.web.bind.annotation.RequestBody
import org.springframework.web.bind.annotation.RequestParam
import org.springframework.web.bind.annotation.RestController
import org.springframework.web.bind.annotation.RestControllerAdvice
import java.time.Instant
import java.util.UUID

data class RegisterRequest(
    @field:Email @field:NotBlank val email: String,
    @field:NotBlank @field:Size(min = 12, max = 200) val password: String,
    @field:NotBlank @field:Size(max = 120) val displayName: String,
    @field:NotBlank @field:Size(max = 120) val city: String,
    @field:Pattern(regexp = "[A-Za-z]{2}") val country: String,
    @field:NotBlank @field:Size(max = 200) val deviceFingerprint: String,
)

data class LoginRequest(
    @field:Email @field:NotBlank val email: String,
    @field:NotBlank @field:Size(max = 200) val password: String,
    @field:NotBlank @field:Size(max = 200) val deviceFingerprint: String,
)

data class SignalView(val code: String, val weight: Int)

data class RiskView(val score: Int, val decision: String, val flagged: Boolean, val signals: List<SignalView>)

data class StepUpView(val challengeId: UUID, val methods: List<String>, val expiresAt: Instant)

data class LoginResponse(
    val status: String,
    val sessionToken: String,
    val sessionId: UUID,
    val csrfToken: String,
    val expiresAt: Instant,
    val risk: RiskView,
    val stepUp: StepUpView?,
    val delayMs: Long,
)

data class OtpRequest(val challengeId: UUID, @field:NotBlank val code: String)

data class PurposeRequest(@field:NotBlank @field:Size(max = 64) val purpose: String)

data class EmailChangeRequest(@field:Email @field:NotBlank val email: String)

data class PasswordChangeRequest(
    @field:NotBlank val currentPassword: String,
    @field:NotBlank @field:Size(min = 12, max = 200) val newPassword: String,
)

data class ListingRequest(
    @field:NotBlank @field:Size(max = 160) val title: String,
    @field:NotBlank @field:Size(max = 4000) val description: String,
    @field:Min(1) @field:Max(100_000_000) val priceCents: Int,
    @field:Pattern(regexp = "EUR") val currency: String,
)

data class BulkPriceRequest(@field:Valid @field:Size(min = 1, max = 20) val updates: List<BulkPriceItem>)

data class BulkPriceItem(val listingId: UUID, @field:Min(1) @field:Max(100_000_000) val priceCents: Int)

data class IbanRequest(@field:NotBlank @field:Size(max = 42) val iban: String)

data class StepUpResult(val status: String, val stepUpUntil: Instant, val sessionToken: String)

data class RecoveryStartRequest(@field:Email @field:NotBlank val email: String)

data class RecoveryVerifyRequest(@field:NotBlank val token: String, @field:NotBlank val supportCode: String)

data class RecoveryCompleteRequest(val token: String? = null, val newPassword: String? = null)

data class ServiceTokenRequest(val scopes: List<String>? = null)

data class SecretScanRequest(@field:NotBlank @field:Size(max = 20000) val content: String)

data class KeyRevokeRequest(@field:NotBlank @field:Size(max = 80) val name: String)

@RestController
class AuthController(
    private val auth: AuthService,
    private val accounts: AccountProtectionService,
    private val stepUp: StepUpService,
    private val properties: AtoProperties,
) {
    @PostMapping("/api/v1/auth/register")
    fun register(@Valid @RequestBody body: RegisterRequest, request: HttpServletRequest): ResponseEntity<RegisteredDealer> {
        val created = auth.register(
            body.email,
            body.password,
            body.displayName,
            body.city,
            body.country,
            body.deviceFingerprint,
            clientIp(request, properties.trustClientIpHeader, properties.clientIpHeader),
        )
        return ResponseEntity.status(HttpStatus.CREATED).body(created)
    }

    @PostMapping("/api/v1/auth/login")
    fun login(@Valid @RequestBody body: LoginRequest, request: HttpServletRequest, response: HttpServletResponse): LoginResponse {
        val result = auth.login(
            body.email,
            body.password,
            body.deviceFingerprint,
            clientIp(request, properties.trustClientIpHeader, properties.clientIpHeader),
            userAgent(request),
            request.getHeader("X-Proposed-Session"),
        )
        writeSessionCookies(response, result.sessionToken, result.csrfToken, properties)
        return result.toResponse()
    }

    @PostMapping("/api/v1/auth/logout")
    fun logout(): Map<String, String> {
        auth.logout(principal())
        return mapOf("status" to "REVOKED")
    }

    @GetMapping("/api/v1/auth/not-me")
    fun notMe(@RequestParam token: String): Map<String, Any> {
        val revoked = auth.notMe(token)
        return mapOf("status" to "SESSIONS_REVOKED", "sessionsRevoked" to revoked)
    }

    @PostMapping("/api/v1/step-up/challenges")
    fun challenge(@Valid @RequestBody body: PurposeRequest): StepUpView {
        val current = principal()
        val issued = stepUp.issueOtp(stepUp.loadUser(current.userId), stepUp.loadSession(current), body.purpose, "STEP_UP")
        return StepUpView(issued.challengeId, issued.methods, issued.expiresAt)
    }

    @PostMapping("/api/v1/step-up/otp")
    fun otp(@Valid @RequestBody body: OtpRequest, response: HttpServletResponse): StepUpResult {
        val verified = stepUp.verifyOtp(principal(), body.challengeId, body.code.trim())
        SessionCookies.write(response, "ato_session", verified.sessionToken, true, properties.cookies.secure, properties.sessionTtl.seconds)
        return StepUpResult("VERIFIED", verified.stepUpUntil, verified.sessionToken)
    }

    @PostMapping("/api/v1/account/email")
    fun email(@Valid @RequestBody body: EmailChangeRequest): com.atoshield.account.EmailHold =
        accounts.changeEmail(principal(), body.email)

    @PostMapping("/api/v1/account/password")
    fun password(@Valid @RequestBody body: PasswordChangeRequest): Map<String, String> {
        accounts.changePassword(principal(), body.currentPassword, body.newPassword)
        return mapOf("status" to "UPDATED")
    }

    @GetMapping("/api/v1/account/revert")
    fun revert(@RequestParam token: String): Map<String, String> = accounts.revert(token)

    @PostMapping("/api/v1/auth/recovery")
    fun recovery(@Valid @RequestBody body: RecoveryStartRequest): ResponseEntity<Map<String, String>> {
        accounts.startRecovery(body.email)
        return ResponseEntity.accepted().body(mapOf("status" to "ACCEPTED"))
    }

    @PostMapping("/api/v1/auth/recovery/verify")
    fun recoveryVerify(@Valid @RequestBody body: RecoveryVerifyRequest) =
        accounts.verifyRecovery(body.token, body.supportCode)

    @PostMapping("/api/v1/auth/recovery/complete")
    fun recoveryComplete(@RequestBody body: RecoveryCompleteRequest): Map<String, String> {
        accounts.rejectDowngrade(body.token)
        return mapOf("status" to "BLOCKED")
    }

    @PostMapping("/api/v1/sessions/{id}/revoke")
    fun revokeSession(@PathVariable id: UUID): Map<String, Any> = auth.revokeOther(principal(), id)

    @PostMapping("/api/v1/sessions/owner-wins")
    fun ownerWins(): Map<String, Any> {
        val locked = auth.ownerWins(principal())
        return mapOf("status" to "OWNER_WINS", "attackerSessionsLocked" to locked)
    }
}

@RestController
class MarketplaceController(private val market: MarketplaceService) {
    @PostMapping("/api/v1/listings")
    fun create(@Valid @RequestBody body: ListingRequest): ResponseEntity<ListingView> {
        val created = market.createListing(principal(), body.title, body.description, body.priceCents, body.currency)
        return ResponseEntity.status(HttpStatus.CREATED).body(created)
    }

    @GetMapping("/api/v1/listings")
    fun mine(): List<ListingView> = market.myListings(principal())

    @GetMapping("/api/v1/catalog")
    fun catalog(): List<CatalogItem> = market.catalog()

    @PostMapping("/api/v1/listings/bulk-price")
    fun bulk(@Valid @RequestBody body: BulkPriceRequest): Map<String, Any> {
        market.changePrices(principal(), body.updates.map { PriceUpdate(it.listingId, it.priceCents) })
        return mapOf("status" to "APPLIED", "count" to body.updates.size)
    }

    @PostMapping("/api/v1/payouts/iban")
    fun iban(@Valid @RequestBody body: IbanRequest): ResponseEntity<PayoutView> {
        val view = market.changeIban(principal(), body.iban)
        return ResponseEntity.status(HttpStatus.ACCEPTED).body(view)
    }

    @GetMapping("/api/v1/payouts")
    fun payout(): PayoutView = market.payout(principal())
}

@RestController
class AuditController(
    private val audit: AuditService,
    private val records: AuditRecordRepository,
) {
    @GetMapping("/api/v1/audit")
    fun mine(): List<Map<String, Any?>> {
        val rows = records.findByActorIdOrderBySeqDesc(principal().userId, PageRequest.of(0, 100))
        return rows.map {
            mapOf(
                "seq" to it.seq,
                "occurredAt" to it.occurredAt,
                "action" to it.action,
                "resourceType" to it.resourceType,
                "resourceId" to it.resourceId,
                "payload" to it.payload,
            )
        }
    }

    @GetMapping("/api/v1/audit/verify")
    fun verify(): ChainVerification = audit.verify()
}

@RestController
class AiController(
    private val incidents: IncidentSummaryService,
    private val scam: ScamDetectionService,
) {
    @PostMapping("/api/v1/ai/summary")
    fun summary() = incidents.summarize(principal().userId)

    @PostMapping("/api/v1/ai/listings/scan")
    fun scan(@Valid @RequestBody body: ListingRequest) =
        scam.detect(body.title, body.description, body.priceCents, duplicate = false)
}

@RestController
class WebAuthnController(private val webAuthn: WebAuthnService) {
    @PostMapping("/api/v1/webauthn/register/options")
    fun registerOptions(): Map<String, Any> = webAuthn.beginRegistration(principal())

    @PostMapping("/api/v1/webauthn/register/finish")
    fun registerFinish(@RequestBody body: JsonNode): Map<String, String> {
        webAuthn.finishRegistration(principal(), body.toString())
        return mapOf("status" to "ENROLLED")
    }

    @PostMapping("/api/v1/webauthn/assertion/options")
    fun assertionOptions(): Map<String, Any> = webAuthn.beginAssertion(principal())

    @PostMapping("/api/v1/webauthn/assertion/finish")
    fun assertionFinish(@RequestBody body: JsonNode, response: HttpServletResponse): Map<String, String> {
        val token = webAuthn.finishAssertion(principal(), body.toString())
        SessionCookies.write(response, "ato_session", token, true, false, 12 * 3600)
        return mapOf("status" to "VERIFIED", "sessionToken" to token)
    }
}

private fun principal(): DealerPrincipal {
    val current = SecurityContextHolder.getContext().authentication?.principal
    if (current !is DealerPrincipal) {
        throw ApiException(HttpStatus.UNAUTHORIZED, "UNAUTHENTICATED", "Sign in required.")
    }
    return current
}

private fun LoginResult.toResponse(): LoginResponse = LoginResponse(
    status = status,
    sessionToken = sessionToken,
    sessionId = sessionId,
    csrfToken = csrfToken,
    expiresAt = expiresAt,
    risk = RiskView(risk.score, risk.decision, risk.flagged, risk.signals.map { SignalView(it.code, it.weight) }),
    stepUp = stepUp?.let { StepUpView(it.challengeId, it.methods, it.expiresAt) },
    delayMs = delayMs,
)

private fun writeSessionCookies(response: HttpServletResponse, sessionToken: String, csrfToken: String, properties: AtoProperties) {
    val maxAge = properties.sessionTtl.seconds
    SessionCookies.write(response, "ato_session", sessionToken, true, properties.cookies.secure, maxAge)
    SessionCookies.write(response, "ato_csrf", csrfToken, false, properties.cookies.secure, maxAge)
}

@RestController
class ListingPageController(
    private val listings: ListingRepository,
    private val users: UserAccountRepository,
) {
    @GetMapping("/listings/{id}", produces = ["text/html"])
    fun page(@PathVariable id: UUID, request: HttpServletRequest): ResponseEntity<String> {
        val listing = listings.findById(id).orElse(null)
            ?: return ResponseEntity.notFound().build()
        if (listing.status != ListingStatus.PUBLISHED) {
            return ResponseEntity.notFound().build()
        }
        val dealer = users.findById(listing.dealerId).orElse(null)
        val nonce = request.getAttribute(SecurityHeadersFilter.NONCE) as? String ?: "none"
        val html = """
            <!DOCTYPE html>
            <html lang="en">
            <head>
              <meta charset="utf-8">
              <title>${HtmlText.encode(listing.title)}</title>
              <style nonce="$nonce">body{font-family:sans-serif}</style>
            </head>
            <body>
              <h1>${HtmlText.encode(listing.title)}</h1>
              <p>${HtmlText.encode(listing.description)}</p>
              <p>${listing.priceCents} ${HtmlText.encode(listing.currency)} · ${HtmlText.encode(dealer?.city ?: "")}</p>
            </body>
            </html>
        """.trimIndent()
        return ResponseEntity.ok().contentType(org.springframework.http.MediaType.TEXT_HTML).body(html)
    }
}

@RestController
class CspReportController(
    private val market: MarketplaceService,
    private val rateGuard: RateGuard,
    private val properties: AtoProperties,
) {
    @PostMapping("/api/v1/security/csp-report")
    fun report(@RequestBody body: JsonNode, request: HttpServletRequest): ResponseEntity<Map<String, Any>> {
        val ip = clientIp(request, properties.trustClientIpHeader, properties.clientIpHeader)
        if (rateGuard.hit("csp:$ip") > 30) {
            throw ApiException(org.springframework.http.HttpStatus.TOO_MANY_REQUESTS, "RATE_LIMIT_IP", "Too many content-security reports.")
        }
        val report = if (body.has("csp-report")) body.path("csp-report") else body
        val documentUri = report.path("document-uri").asText(report.path("documentUri").asText(""))
        val directive = report.path("violated-directive").asText(report.path("effective-directive").asText("script-src"))
        val blocked = report.path("blocked-uri").asText(null)
        val quarantined = market.recordCspReport(documentUri, directive, blocked, ip)
        return ResponseEntity.accepted().body(mapOf("status" to "RECORDED", "quarantined" to quarantined))
    }
}

@RestController
class InternalApiController(
    private val serviceAccounts: ServiceAccountService,
    private val audit: AuditService,
    private val properties: AtoProperties,
) {
    @PostMapping("/api/v1/internal/tokens")
    fun tokens(request: HttpServletRequest): Map<String, Any> {
        val body = request.inputStream.readBytes().toString(Charsets.UTF_8)
        val secret = request.getHeader("X-Api-Key") ?: ""
        val timestamp = request.getHeader("X-Key-Timestamp") ?: ""
        val signature = request.getHeader("X-Key-Signature") ?: ""
        val requested = if (body.isBlank()) {
            null
        } else {
            val node = com.fasterxml.jackson.module.kotlin.jacksonObjectMapper().readTree(body)
            if (node.has("scopes") && node.path("scopes").isArray) {
                node.path("scopes").map { it.asText() }
            } else {
                null
            }
        }
        val issued = serviceAccounts.exchange(
            secret,
            timestamp,
            signature,
            request.method,
            request.requestURI,
            body,
            clientIp(request, properties.trustClientIpHeader, properties.clientIpHeader),
            requested,
        )
        return mapOf("token" to issued.token, "expiresAt" to issued.expiresAt, "scopes" to issued.scopes)
    }

    @GetMapping("/api/v1/internal/audit/verify")
    fun verify(): ChainVerification {
        serviceAccounts.requireScope(servicePrincipal(), "audit:read")
        return audit.verify()
    }

    @PostMapping("/api/v1/internal/secrets/scan")
    fun scan(@Valid @RequestBody body: SecretScanRequest): Map<String, Any> {
        val hits = serviceAccounts.scan(servicePrincipal(), body.content)
        return mapOf("found" to hits.isNotEmpty(), "rules" to hits)
    }

    @PostMapping("/api/v1/internal/keys/revoke")
    fun revoke(@Valid @RequestBody body: KeyRevokeRequest): Map<String, String> {
        serviceAccounts.revokeNamed(servicePrincipal(), body.name)
        return mapOf("status" to "REVOKED", "name" to body.name)
    }
}

private fun servicePrincipal(): ServicePrincipal {
    val current = org.springframework.security.core.context.SecurityContextHolder.getContext().authentication?.principal
    if (current !is ServicePrincipal) {
        throw ApiException(org.springframework.http.HttpStatus.UNAUTHORIZED, "UNAUTHENTICATED", "A service token is required.")
    }
    return current
}

@RestControllerAdvice
class ApiExceptionHandler {
    @ExceptionHandler(ApiException::class)
    fun handle(ex: ApiException): ResponseEntity<ApiError> =
        ResponseEntity.status(ex.status).body(ApiError(ex.code, ex.message ?: "Request failed.", ex.details))

    @ExceptionHandler(MethodArgumentNotValidException::class)
    fun invalid(ex: MethodArgumentNotValidException): ResponseEntity<ApiError> {
        val fields = ex.bindingResult.fieldErrors.associate { it.field to (it.defaultMessage ?: "invalid") }
        return ResponseEntity.badRequest().body(ApiError("VALIDATION", "Request is invalid.", mapOf("fields" to fields)))
    }
}
