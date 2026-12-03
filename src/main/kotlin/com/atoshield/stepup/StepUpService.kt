package com.atoshield.stepup

import com.atoshield.audit.AuditService
import com.atoshield.auth.DealerPrincipal
import com.atoshield.auth.SessionActivation
import com.atoshield.common.ApiException
import com.atoshield.common.Hashes
import com.atoshield.common.Tokens
import com.atoshield.config.AtoProperties
import com.atoshield.domain.AuthSession
import com.atoshield.domain.AuthSessionRepository
import com.atoshield.domain.Decisions
import com.atoshield.domain.StepUpChallenge
import com.atoshield.domain.StepUpChallengeRepository
import com.atoshield.domain.UserAccount
import com.atoshield.domain.UserAccountRepository
import com.atoshield.domain.WebAuthnCredentialRepository
import com.atoshield.guard.RateGuard
import com.atoshield.metrics.SecurityMetrics
import com.atoshield.notify.NotificationService
import com.atoshield.policy.StepUpMethods
import org.springframework.http.HttpStatus
import org.springframework.stereotype.Service
import org.springframework.transaction.annotation.Transactional
import java.time.Clock
import java.time.Instant
import java.util.UUID

data class IssuedChallenge(
    val challengeId: UUID,
    val methods: List<String>,
    val expiresAt: Instant,
)

data class VerifiedStepUp(
    val stepUpUntil: Instant,
    val sessionToken: String,
)

@Service
class StepUpService(
    private val challenges: StepUpChallengeRepository,
    private val sessions: AuthSessionRepository,
    private val users: UserAccountRepository,
    private val credentials: WebAuthnCredentialRepository,
    private val notifications: NotificationService,
    private val activation: SessionActivation,
    private val audit: AuditService,
    private val rateGuard: RateGuard,
    private val properties: AtoProperties,
    private val clock: Clock,
    private val metrics: SecurityMetrics,
) {
    fun loadSession(principal: DealerPrincipal): AuthSession =
        sessions.findById(principal.sessionId).orElseThrow {
            ApiException(HttpStatus.UNAUTHORIZED, "UNAUTHENTICATED", "Sign in required.")
        }

    fun loadUser(userId: UUID): UserAccount =
        users.findById(userId).orElseThrow {
            ApiException(HttpStatus.UNAUTHORIZED, "UNAUTHENTICATED", "Sign in required.")
        }

    fun methods(userId: UUID, decision: String): List<String> {
        val enrolled = credentials.countByUserId(userId) > 0
        val strong = decision == Decisions.STEP_UP_STRONG
        return StepUpMethods.available(enrolled, strong, properties.stepUp.requirePasskeyWhenEnrolled)
    }

    @Transactional(noRollbackFor = [ApiException::class])
    fun issueOtp(user: UserAccount, session: AuthSession, purpose: String, decision: String): IssuedChallenge {
        val issued = rateGuard.hit("otp:user:${user.id}", properties.stepUp.fatigueWindow)
        if (issued > properties.stepUp.fatigueMax) {
            if (issued == properties.stepUp.fatigueMax.toLong() + 1L) {
                audit.append(
                    user.id,
                    "MFA_FATIGUE",
                    "user",
                    user.id.toString(),
                    mapOf("issued" to issued, "purpose" to purpose),
                )
                notifications.mfaFatigue(user, issued.toInt())
                metrics.increment("ato.mfa.fatigue")
            }
            throw ApiException(
                HttpStatus.TOO_MANY_REQUESTS,
                "MFA_FATIGUE",
                "Too many verification codes were requested. Wait before trying again, and review recent sign-in mail.",
            )
        }
        val code = Tokens.otpCode()
        val now = clock.instant()
        val saved = challenges.save(
            StepUpChallenge(
                userId = user.id,
                sessionId = session.id,
                method = "EMAIL_OTP",
                purpose = purpose,
                codeHash = Hashes.hex(Hashes.hmacSha256(properties.otpPepper, code)),
                expiresAt = now.plus(properties.stepUp.otpTtl),
                createdAt = now,
            ),
        )
        notifications.otp(user, code, purpose)
        metrics.increment("ato.stepup.issued", "method", "EMAIL_OTP")
        return IssuedChallenge(saved.id, methods(user.id, decision), saved.expiresAt)
    }

    @Transactional(noRollbackFor = [ApiException::class])
    fun verifyOtp(principal: DealerPrincipal, challengeId: UUID, code: String): VerifiedStepUp {
        val challenge = challenges.findById(challengeId).orElseThrow {
            ApiException(HttpStatus.UNAUTHORIZED, "STEP_UP_FAILED", "That code is not valid.")
        }
        if (challenge.sessionId != principal.sessionId) {
            audit.append(principal.userId, "OTP_NOT_BOUND", "session", principal.sessionId.toString(), mapOf("challenge" to challengeId.toString()))
            metrics.increment("ato.stepup.verified", "method", "EMAIL_OTP", "result", "unbound")
            throw ApiException(HttpStatus.UNAUTHORIZED, "OTP_NOT_BOUND", "That code is not valid for this session.")
        }
        if (challenge.consumedAt != null) {
            audit.append(principal.userId, "OTP_REPLAY", "session", principal.sessionId.toString(), mapOf("challenge" to challengeId.toString()))
            metrics.increment("ato.otp.replay")
            throw ApiException(HttpStatus.UNAUTHORIZED, "OTP_REPLAY", "That code was already used.")
        }
        if (!challenge.expiresAt.isAfter(clock.instant()) || challenge.attempts >= properties.stepUp.maxAttempts) {
            challenge.consumedAt = clock.instant()
            metrics.increment("ato.otp.locked")
            throw ApiException(HttpStatus.UNAUTHORIZED, "OTP_LOCKED", "That code is no longer valid.")
        }
        val expected = Hashes.hmacSha256(properties.otpPepper, code)
        val actual = challenge.codeHash?.let { hexToBytes(it) } ?: ByteArray(0)
        if (!Hashes.constantTimeEquals(expected, actual)) {
            challenge.attempts += 1
            if (challenge.attempts >= properties.stepUp.maxAttempts) {
                challenge.consumedAt = clock.instant()
                audit.append(principal.userId, "OTP_LOCKED", "session", principal.sessionId.toString(), mapOf("method" to "EMAIL_OTP"))
                notifications.mfaLocked(loadUser(principal.userId))
                metrics.increment("ato.otp.locked")
                throw ApiException(HttpStatus.UNAUTHORIZED, "OTP_LOCKED", "Too many wrong codes. Request a new one.")
            }
            audit.append(principal.userId, "STEP_UP_FAILED", "session", principal.sessionId.toString(), mapOf("method" to "EMAIL_OTP"))
            metrics.increment("ato.stepup.verified", "method", "EMAIL_OTP", "result", "failed")
            throw ApiException(HttpStatus.UNAUTHORIZED, "STEP_UP_FAILED", "That code is not valid.")
        }
        challenge.consumedAt = clock.instant()
        challenge.succeeded = true
        val session = sessions.findById(principal.sessionId).orElseThrow()
        val rotated = activation.activate(session)
        session.stepUpPurpose = challenge.purpose
        audit.append(
            principal.userId,
            "STEP_UP_SUCCEEDED",
            "session",
            session.id.toString(),
            mapOf("method" to "EMAIL_OTP", "purpose" to challenge.purpose, "sessionRotated" to true),
        )
        metrics.increment("ato.stepup.verified", "method", "EMAIL_OTP", "result", "success")
        return VerifiedStepUp(session.stepUpUntil ?: clock.instant(), rotated)
    }

    @Transactional
    fun markPasskey(principal: DealerPrincipal): VerifiedStepUp {
        val session = sessions.findById(principal.sessionId).orElseThrow()
        val rotated = activation.activate(session)
        session.stepUpPurpose = "PASSKEY"
        audit.append(principal.userId, "STEP_UP_SUCCEEDED", "session", session.id.toString(), mapOf("method" to "PASSKEY", "sessionRotated" to true))
        metrics.increment("ato.stepup.verified", "method", "PASSKEY", "result", "success")
        return VerifiedStepUp(session.stepUpUntil ?: clock.instant(), rotated)
    }

    fun requirePurpose(principal: DealerPrincipal, purpose: String): AuthSession {
        val session = requireFresh(principal)
        if (session.stepUpPurpose != purpose) {
            metrics.increment("ato.sensitive.blocked", "action", "STEP_UP_PURPOSE")
            throw ApiException(
                HttpStatus.FORBIDDEN,
                "STEP_UP_PURPOSE",
                "This action needs a fresh step-up issued for $purpose.",
            )
        }
        return session
    }

    fun isFresh(principal: DealerPrincipal): Boolean {
        val session = sessions.findById(principal.sessionId).orElse(null) ?: return false
        if (session.revokedAt != null || !session.expiresAt.isAfter(clock.instant())) return false
        return session.stepUpUntil?.isAfter(clock.instant()) == true
    }

    fun requireFresh(principal: DealerPrincipal): AuthSession {
        val session = sessions.findById(principal.sessionId).orElseThrow {
            ApiException(HttpStatus.UNAUTHORIZED, "UNAUTHENTICATED", "Sign in required.")
        }
        if (session.revokedAt != null || !session.expiresAt.isAfter(clock.instant())) {
            throw ApiException(HttpStatus.UNAUTHORIZED, "UNAUTHENTICATED", "Sign in required.")
        }
        if (session.stepUpUntil?.isAfter(clock.instant()) != true) {
            metrics.increment("ato.sensitive.blocked", "action", "FRESH_STEP_UP")
            throw ApiException(HttpStatus.FORBIDDEN, "STEP_UP_REQUIRED", "This action needs a fresh step-up.")
        }
        return session
    }

    private fun hexToBytes(hex: String): ByteArray {
        if (hex.length % 2 != 0) return ByteArray(0)
        return ByteArray(hex.length / 2) { index ->
            hex.substring(index * 2, index * 2 + 2).toInt(16).toByte()
        }
    }
}
