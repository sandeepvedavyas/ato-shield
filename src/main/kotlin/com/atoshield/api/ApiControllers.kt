package com.atoshield.api

import com.atoshield.ai.IncidentSummaryService
import com.atoshield.ai.ScamDetectionService
import com.atoshield.audit.AuditService
import com.atoshield.audit.ChainVerification
import com.atoshield.auth.AuthService
import com.atoshield.auth.DealerPrincipal
import com.atoshield.auth.LoginResult
import com.atoshield.auth.RegisteredDealer
import com.atoshield.common.ApiError
import com.atoshield.common.ApiException
import com.atoshield.common.clientIp
import com.atoshield.common.userAgent
import com.atoshield.config.AtoProperties
import com.atoshield.domain.AuditRecordRepository
import com.atoshield.market.CatalogItem
import com.atoshield.market.ListingView
import com.atoshield.market.MarketplaceService
import com.atoshield.market.PayoutView
import com.atoshield.market.PriceUpdate
import com.atoshield.stepup.StepUpService
import com.atoshield.webauthn.WebAuthnService
import com.fasterxml.jackson.databind.JsonNode
import jakarta.servlet.http.HttpServletRequest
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

data class StepUpResult(val status: String, val stepUpUntil: Instant)

@RestController
class AuthController(
    private val auth: AuthService,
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
    fun login(@Valid @RequestBody body: LoginRequest, request: HttpServletRequest): LoginResponse {
        val result = auth.login(
            body.email,
            body.password,
            body.deviceFingerprint,
            clientIp(request, properties.trustClientIpHeader, properties.clientIpHeader),
            userAgent(request),
        )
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
    fun otp(@Valid @RequestBody body: OtpRequest): StepUpResult {
        val until = stepUp.verifyOtp(principal(), body.challengeId, body.code.trim())
        return StepUpResult("VERIFIED", until)
    }

    @PostMapping("/api/v1/account/email")
    fun email(@Valid @RequestBody body: EmailChangeRequest): Map<String, String> {
        auth.changeEmail(principal(), body.email)
        return mapOf("status" to "UPDATED")
    }

    @PostMapping("/api/v1/account/password")
    fun password(@Valid @RequestBody body: PasswordChangeRequest): Map<String, String> {
        auth.changePassword(principal(), body.currentPassword, body.newPassword)
        return mapOf("status" to "UPDATED")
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
    fun assertionFinish(@RequestBody body: JsonNode): Map<String, String> {
        webAuthn.finishAssertion(principal(), body.toString())
        return mapOf("status" to "VERIFIED")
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
    expiresAt = expiresAt,
    risk = RiskView(risk.score, risk.decision, risk.flagged, risk.signals.map { SignalView(it.code, it.weight) }),
    stepUp = stepUp?.let { StepUpView(it.challengeId, it.methods, it.expiresAt) },
    delayMs = delayMs,
)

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
