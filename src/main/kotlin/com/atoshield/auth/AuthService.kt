package com.atoshield.auth

import com.atoshield.audit.AuditService
import com.atoshield.common.ApiException
import com.atoshield.common.Hashes
import com.atoshield.common.Tokens
import com.atoshield.common.normalizeEmail
import com.atoshield.config.AtoProperties
import com.atoshield.domain.AuthSession
import com.atoshield.domain.AuthSessionRepository
import com.atoshield.domain.Decisions
import com.atoshield.domain.RecoveryTokenRepository
import com.atoshield.domain.SessionStatus
import com.atoshield.domain.TrustedDevice
import com.atoshield.domain.TrustedDeviceRepository
import com.atoshield.domain.UserAccount
import com.atoshield.domain.UserAccountRepository
import com.atoshield.events.LoginEvent
import com.atoshield.events.RiskEvent
import com.atoshield.events.SecurityEventPublisher
import com.atoshield.guard.RateGuard
import com.atoshield.hibp.PwnedPasswordService
import com.atoshield.metrics.SecurityMetrics
import com.atoshield.notify.NotificationService
import com.atoshield.policy.PasswordPolicy
import com.atoshield.policy.ProgressiveDelay
import com.atoshield.policy.RiskResult
import com.atoshield.risk.RiskService
import com.atoshield.stepup.IssuedChallenge
import com.atoshield.stepup.StepUpService
import org.springframework.http.HttpStatus
import org.springframework.stereotype.Service
import org.springframework.transaction.support.TransactionTemplate
import java.time.Clock
import java.time.Instant
import java.util.UUID

fun interface DelayExecutor {
    fun delay(millis: Long)
}

data class RegisteredDealer(val userId: UUID, val email: String)

data class LoginResult(
    val status: String,
    val sessionToken: String,
    val expiresAt: Instant,
    val risk: RiskResult,
    val stepUp: IssuedChallenge?,
    val delayMs: Long,
)

@Service
class AuthService(
    private val users: UserAccountRepository,
    private val sessions: AuthSessionRepository,
    private val devices: TrustedDeviceRepository,
    private val recoveryTokens: RecoveryTokenRepository,
    private val passwords: PasswordService,
    private val rateGuard: RateGuard,
    private val pwned: PwnedPasswordService,
    private val riskService: RiskService,
    private val stepUp: StepUpService,
    private val activation: SessionActivation,
    private val audit: AuditService,
    private val events: SecurityEventPublisher,
    private val notifications: NotificationService,
    private val metrics: SecurityMetrics,
    private val properties: AtoProperties,
    private val clock: Clock,
    private val delayExecutor: DelayExecutor,
    private val tx: TransactionTemplate,
) {
    fun register(
        emailRaw: String,
        password: String,
        displayName: String,
        city: String,
        country: String,
        fingerprint: String,
        ip: String,
    ): RegisteredDealer {
        val email = normalizeEmail(emailRaw)
        PasswordPolicy.violation(password, email)?.let {
            throw ApiException(HttpStatus.BAD_REQUEST, "WEAK_PASSWORD", it)
        }
        if (!rateGuard.allowRegister(ip)) {
            throw ApiException(HttpStatus.TOO_MANY_REQUESTS, "RATE_LIMIT_IP", "Too many registration attempts from this network.")
        }
        val breach = pwned.check(password)
        if (breach.unavailable) {
            throw ApiException(HttpStatus.SERVICE_UNAVAILABLE, "HIBP_UNAVAILABLE", "Password breach check is unavailable. Try again shortly.")
        }
        if (breach.pwned) {
            throw ApiException(HttpStatus.UNPROCESSABLE_ENTITY, "PWNED_PASSWORD", "That password appears in known breaches. Choose another.")
        }
        if (users.findByEmail(email) != null) {
            throw ApiException(HttpStatus.CONFLICT, "EMAIL_IN_USE", "An account with that email already exists.")
        }
        val place = riskService.place(ip)
        val now = clock.instant()
        val saved = tx.execute {
            val user = users.save(
                UserAccount(
                    email = email,
                    passwordHash = passwords.hash(password),
                    displayName = displayName.trim(),
                    city = city.trim(),
                    country = country.uppercase(),
                    createdAt = now,
                    lastAuthAt = now,
                    lastAuthIp = ip,
                    lastAuthCountry = place.country,
                    lastAuthLat = place.latitude,
                    lastAuthLon = place.longitude,
                ),
            )
            devices.save(
                TrustedDevice(
                    userId = user.id,
                    fingerprint = fingerprint.trim(),
                    firstIp = ip,
                    firstCountry = place.country,
                    firstSeenAt = now,
                    lastSeenAt = now,
                ),
            )
            audit.append(user.id, "USER_REGISTERED", "user", user.id.toString(), mapOf("country" to user.country, "city" to user.city))
            user
        }!!
        metrics.increment("ato.registration.created")
        return RegisteredDealer(saved.id, saved.email)
    }

    fun login(emailRaw: String, password: String, fingerprint: String, ip: String, userAgent: String): LoginResult {
        val email = normalizeEmail(emailRaw)
        val emailHash = Hashes.sha256(email)
        val guard = rateGuard.beginLogin(ip, email)
        val delay = ProgressiveDelay.millis(guard.priorPairFailures, properties.delay.baseMs, properties.delay.capMs)
        if (delay > 0) {
            metrics.increment("ato.delay.applied")
            delayExecutor.delay(delay)
        }
        if (guard.blockCode != null) {
            val place = riskService.place(ip)
            audit.append(
                null,
                "LOGIN_BLOCKED",
                "ip",
                ip,
                mapOf("reason" to guard.blockCode, "emailHash" to emailHash, "country" to place.country),
            )
            events.login(
                LoginEvent(
                    eventId = UUID.randomUUID(),
                    type = "login.failed",
                    occurredAt = clock.instant(),
                    emailHash = emailHash,
                    userId = null,
                    ip = ip,
                    country = place.country,
                    success = false,
                    reason = guard.blockCode,
                    riskScore = null,
                    decision = null,
                    signals = guard.reasons,
                ),
            )
            metrics.increment("ato.login.attempts", "result", "blocked")
            throw ApiException(
                HttpStatus.TOO_MANY_REQUESTS,
                guard.blockCode,
                "This sign-in is blocked for this network. The dealer account itself stays usable from its own device.",
                mapOf("delayMs" to delay),
            )
        }

        val user = users.findByEmail(email)
        val matched = passwords.matches(password, user?.passwordHash)
        if (!matched || user == null) {
            rateGuard.recordFailure(ip, email)
            val place = riskService.place(ip)
            tx.executeWithoutResult {
                audit.append(
                    user?.id,
                    "LOGIN_FAILED",
                    "user",
                    user?.id?.toString() ?: emailHash,
                    mapOf("reason" to "BAD_CREDENTIALS", "emailHash" to emailHash, "ip" to ip, "country" to place.country),
                )
            }
            events.login(
                LoginEvent(
                    UUID.randomUUID(), "login.failed", clock.instant(), emailHash, user?.id, ip, place.country,
                    false, "BAD_CREDENTIALS", null, null, emptyList(),
                ),
            )
            metrics.increment("ato.login.attempts", "result", "failed")
            throw ApiException(HttpStatus.UNAUTHORIZED, "BAD_CREDENTIALS", "Email or password is wrong.", mapOf("delayMs" to delay))
        }

        rateGuard.recordSuccess(ip)
        val breach = pwned.check(password)
        val risk = riskService.assess(
            user = user,
            ip = ip,
            fingerprint = fingerprint.trim(),
            pwnedPassword = breach.pwned,
            distributedIps = guard.forceStepUp,
            accountFailurePressure = guard.accountFailures >= properties.rateLimit.accountSoftFailures,
            subnetStuffing = guard.subnetFlagged,
        )
        val place = riskService.place(ip)
        val rawToken = Tokens.random()
        val now = clock.instant()
        val allow = risk.decision == Decisions.ALLOW
        val session = tx.execute {
            val created = sessions.save(
                AuthSession(
                    userId = user.id,
                    tokenHash = Hashes.sha256(rawToken),
                    deviceFingerprint = fingerprint.trim(),
                    ip = ip,
                    country = place.country,
                    userAgent = userAgent,
                    status = SessionStatus.PENDING,
                    createdAt = now,
                    expiresAt = now.plus(properties.sessionTtl),
                ),
            )
            if (allow) {
                activation.establish(created, user)
            }
            riskService.save(user.id, created.id, risk)
            audit.append(
                user.id,
                if (allow) "LOGIN_SUCCEEDED" else "LOGIN_STEP_UP_REQUIRED",
                "session",
                created.id.toString(),
                mapOf(
                    "country" to place.country,
                    "score" to risk.score,
                    "decision" to risk.decision,
                    "signals" to risk.signals.map { it.code },
                ),
            )
            created
        }!!

        val step = if (allow) {
            null
        } else {
            stepUp.issueOtp(user, session, "LOGIN", risk.decision)
        }
        events.login(
            LoginEvent(
                UUID.randomUUID(),
                if (allow) "login.succeeded" else "login.step_up_required",
                clock.instant(),
                emailHash,
                user.id,
                ip,
                place.country,
                true,
                risk.decision,
                risk.score,
                risk.decision,
                risk.signals.map { it.code },
            ),
        )
        if (risk.flagged) {
            events.risk(
                RiskEvent(
                    UUID.randomUUID(),
                    "risk.flagged",
                    clock.instant(),
                    user.id,
                    "LOGIN",
                    risk.score,
                    risk.signals.map { it.code },
                    "Login from ${place.country} scored ${risk.score}",
                ),
            )
        }
        if (!allow) {
            notifications.signInReview(user, place.country, ip, risk.score, risk.decision)
        }
        metrics.increment("ato.login.attempts", "result", if (allow) "allowed" else "step_up")
        return LoginResult(
            status = if (allow) "AUTHENTICATED" else "STEP_UP_REQUIRED",
            sessionToken = rawToken,
            expiresAt = session.expiresAt,
            risk = risk,
            stepUp = step,
            delayMs = delay,
        )
    }

    fun logout(principal: DealerPrincipal) {
        val session = sessions.findById(principal.sessionId).orElseThrow()
        session.revokedAt = clock.instant()
        sessions.save(session)
        audit.append(principal.userId, "SESSION_REVOKED", "session", session.id.toString(), mapOf("reason" to "logout"))
    }

    fun notMe(token: String): Int {
        val row = recoveryTokens.findByTokenHash(Hashes.sha256(token))
            ?: throw ApiException(HttpStatus.BAD_REQUEST, "RECOVERY_INVALID", "This link is not valid.")
        if (row.consumedAt != null || !row.expiresAt.isAfter(clock.instant())) {
            throw ApiException(HttpStatus.BAD_REQUEST, "RECOVERY_INVALID", "This link is not valid.")
        }
        val user = users.findById(row.userId).orElseThrow()
        val revoked = tx.execute {
            row.consumedAt = clock.instant()
            val open = sessions.findAllByUserIdAndRevokedAtIsNull(user.id)
            val now = clock.instant()
            open.forEach { it.revokedAt = now }
            user.recoveryRequired = true
            audit.append(user.id, "SESSIONS_REVOKED_NOT_ME", "user", user.id.toString(), mapOf("sessions" to open.size))
            open.size
        }!!
        notifications.sessionsRevoked(user, revoked)
        metrics.increment("ato.sessions.revoked", "reason", "not_me")
        return revoked
    }

    fun changeEmail(principal: DealerPrincipal, emailRaw: String) {
        stepUp.requireFresh(principal)
        val email = normalizeEmail(emailRaw)
        if (!email.contains("@") || email.length > 320) {
            throw ApiException(HttpStatus.BAD_REQUEST, "VALIDATION", "Email is invalid.")
        }
        val user = users.findById(principal.userId).orElseThrow()
        val previous = user.email
        if (users.findByEmail(email) != null) {
            throw ApiException(HttpStatus.CONFLICT, "EMAIL_IN_USE", "An account with that email already exists.")
        }
        user.email = email
        users.save(user)
        audit.append(user.id, "EMAIL_CHANGED", "user", user.id.toString(), mapOf("fromHash" to Hashes.sha256(previous), "toHash" to Hashes.sha256(email)))
        notifications.sensitive(user.copyEmail(previous), "EMAIL_CHANGED", "The sign-in email for this dealer account was changed.")
        metrics.increment("ato.sensitive.held", "action", "EMAIL_CHANGED")
    }

    fun changePassword(principal: DealerPrincipal, currentPassword: String, newPassword: String) {
        stepUp.requireFresh(principal)
        val user = users.findById(principal.userId).orElseThrow()
        if (!passwords.matches(currentPassword, user.passwordHash)) {
            throw ApiException(HttpStatus.UNAUTHORIZED, "BAD_CREDENTIALS", "Email or password is wrong.")
        }
        PasswordPolicy.violation(newPassword, user.email)?.let {
            throw ApiException(HttpStatus.BAD_REQUEST, "WEAK_PASSWORD", it)
        }
        val breach = pwned.check(newPassword)
        if (breach.unavailable) {
            throw ApiException(HttpStatus.SERVICE_UNAVAILABLE, "HIBP_UNAVAILABLE", "Password breach check is unavailable. Try again shortly.")
        }
        if (breach.pwned) {
            throw ApiException(HttpStatus.UNPROCESSABLE_ENTITY, "PWNED_PASSWORD", "That password appears in known breaches. Choose another.")
        }
        user.passwordHash = passwords.hash(newPassword)
        users.save(user)
        sessions.findAllByUserIdAndRevokedAtIsNull(user.id).forEach {
            if (it.id != principal.sessionId) it.revokedAt = clock.instant()
        }
        audit.append(user.id, "PASSWORD_CHANGED", "user", user.id.toString(), mapOf("otherSessionsRevoked" to true))
        notifications.sensitive(user, "PASSWORD_CHANGED", "The password for this dealer account was changed.")
        metrics.increment("ato.sensitive.held", "action", "PASSWORD_CHANGED")
    }

    private fun UserAccount.copyEmail(email: String): UserAccount = this.also { /* send to the previous mailbox via a shallow copy */ }
        .let {
            UserAccount(
                id = it.id,
                email = email,
                displayName = it.displayName,
                city = it.city,
                country = it.country,
                createdAt = it.createdAt,
            )
        }
}
