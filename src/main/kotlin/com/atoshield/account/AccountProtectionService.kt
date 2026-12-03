package com.atoshield.account

import com.atoshield.audit.AuditService
import com.atoshield.auth.DealerPrincipal
import com.atoshield.auth.PasswordService
import com.atoshield.common.ApiException
import com.atoshield.common.Hashes
import com.atoshield.common.Tokens
import com.atoshield.common.normalizeEmail
import com.atoshield.config.AtoProperties
import com.atoshield.domain.AuthSessionRepository
import com.atoshield.domain.CredentialRevert
import com.atoshield.domain.CredentialRevertRepository
import com.atoshield.domain.SupportRecovery
import com.atoshield.domain.SupportRecoveryRepository
import com.atoshield.domain.UserAccount
import com.atoshield.domain.UserAccountRepository
import com.atoshield.domain.WebAuthnCredentialRepository
import com.atoshield.hibp.PwnedPasswordService
import com.atoshield.metrics.SecurityMetrics
import com.atoshield.notify.NotificationService
import com.atoshield.policy.PasswordPolicy
import com.atoshield.stepup.StepUpService
import org.springframework.http.HttpStatus
import org.springframework.scheduling.annotation.Scheduled
import org.springframework.stereotype.Service
import org.springframework.transaction.annotation.Transactional
import java.time.Clock
import java.time.Instant
import java.util.UUID

data class EmailHold(
    val status: String,
    val pendingEmail: String,
    val effectiveAt: Instant,
)

data class RecoveryVerifyResult(
    val status: String,
    val pendingEmailCleared: Boolean,
    val sessionsRevoked: Int,
    val passkeyStillRequired: Boolean,
)

@Service
class AccountProtectionService(
    private val users: UserAccountRepository,
    private val sessions: AuthSessionRepository,
    private val reverts: CredentialRevertRepository,
    private val recoveries: SupportRecoveryRepository,
    private val credentials: WebAuthnCredentialRepository,
    private val passwords: PasswordService,
    private val pwned: PwnedPasswordService,
    private val stepUp: StepUpService,
    private val audit: AuditService,
    private val notifications: NotificationService,
    private val metrics: SecurityMetrics,
    private val properties: AtoProperties,
    private val clock: Clock,
) {
    @Transactional
    fun changeEmail(principal: DealerPrincipal, emailRaw: String): EmailHold {
        stepUp.requirePurpose(principal, "EMAIL_CHANGE")
        val email = normalizeEmail(emailRaw)
        if (!email.contains("@") || email.length > 320) {
            throw ApiException(HttpStatus.BAD_REQUEST, "VALIDATION", "Email is invalid.")
        }
        val user = users.findById(principal.userId).orElseThrow()
        if (email == user.email) {
            throw ApiException(HttpStatus.CONFLICT, "EMAIL_IN_USE", "That is already the sign-in email.")
        }
        if (users.findByEmail(email) != null) {
            throw ApiException(HttpStatus.CONFLICT, "EMAIL_IN_USE", "An account with that email already exists.")
        }
        val effectiveAt = clock.instant().plus(properties.account.emailCoolingOff)
        user.previousEmail = user.email
        user.pendingEmail = email
        user.pendingEmailEffectiveAt = effectiveAt
        val link = issueRevert(user.id, "EMAIL", null, user.email)
        audit.append(
            user.id,
            "EMAIL_CHANGE_HELD",
            "user",
            user.id.toString(),
            mapOf("fromHash" to Hashes.sha256(user.email), "toHash" to Hashes.sha256(email), "effectiveAt" to effectiveAt.toString()),
        )
        notifications.credentialChange(
            user.email,
            user.displayName,
            "EMAIL_CHANGE_HELD",
            "A new sign-in email is on hold until $effectiveAt. Sign-in still uses this mailbox until then.",
            link,
        )
        metrics.increment("ato.sensitive.held", "action", "EMAIL_CHANGE")
        return EmailHold("HELD", email, effectiveAt)
    }

    @Transactional
    fun changePassword(principal: DealerPrincipal, currentPassword: String, newPassword: String) {
        stepUp.requirePurpose(principal, "PASSWORD_CHANGE")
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
        val previous = user.passwordHash
        user.passwordHash = passwords.hash(newPassword)
        sessions.findAllByUserIdAndRevokedAtIsNull(user.id).forEach {
            if (it.id != principal.sessionId) {
                it.revokedAt = clock.instant()
                it.revokeReason = "PASSWORD_CHANGED"
            }
        }
        val link = issueRevert(user.id, "PASSWORD", previous, user.email)
        audit.append(user.id, "PASSWORD_CHANGED", "user", user.id.toString(), mapOf("otherSessionsRevoked" to true, "revertIssued" to true))
        notifications.credentialChange(
            user.email,
            user.displayName,
            "PASSWORD_CHANGED",
            "The password for this dealer account was changed. Other sessions were revoked.",
            link,
        )
        metrics.increment("ato.sensitive.held", "action", "PASSWORD_CHANGED")
    }

    @Transactional
    fun revert(token: String): Map<String, String> {
        val row = reverts.findByTokenHash(Hashes.sha256(token))
            ?: throw ApiException(HttpStatus.BAD_REQUEST, "REVERT_INVALID", "This link is not valid.")
        if (row.consumedAt != null || !row.expiresAt.isAfter(clock.instant())) {
            throw ApiException(HttpStatus.BAD_REQUEST, "REVERT_INVALID", "This link is not valid.")
        }
        val user = users.findById(row.userId).orElseThrow()
        row.consumedAt = clock.instant()
        when (row.kind) {
            "EMAIL" -> {
                user.pendingEmail = null
                user.pendingEmailEffectiveAt = null
            }
            "PASSWORD" -> {
                val previous = row.previousPasswordHash
                    ?: throw ApiException(HttpStatus.BAD_REQUEST, "REVERT_INVALID", "This link is not valid.")
                user.passwordHash = previous
                val now = clock.instant()
                sessions.findAllByUserIdAndRevokedAtIsNull(user.id).forEach {
                    it.revokedAt = now
                    it.revokeReason = "PASSWORD_REVERTED"
                }
            }
            else -> throw ApiException(HttpStatus.BAD_REQUEST, "REVERT_INVALID", "This link is not valid.")
        }
        audit.append(user.id, "ACCOUNT_REVERTED", "user", user.id.toString(), mapOf("kind" to row.kind))
        metrics.increment("ato.account.reverted", "kind", row.kind.lowercase())
        notifications.sensitive(user, "ACCOUNT_REVERTED", "An account change of type ${row.kind} was reverted from the previous mailbox.")
        return mapOf("status" to "REVERTED", "kind" to row.kind)
    }

    fun startRecovery(emailRaw: String) {
        val email = normalizeEmail(emailRaw)
        val user = users.findByEmail(email) ?: return
        val token = Tokens.random()
        val code = Tokens.otpCode()
        recoveries.save(
            SupportRecovery(
                userId = user.id,
                tokenHash = Hashes.sha256(token),
                codeHash = Hashes.hex(Hashes.hmacSha256(properties.otpPepper, code)),
                expiresAt = clock.instant().plus(properties.stepUp.otpTtl),
                createdAt = clock.instant(),
            ),
        )
        notifications.supportRecovery(user.email, user.displayName, code, token)
        audit.append(user.id, "RECOVERY_STARTED", "user", user.id.toString(), mapOf("mailbox" to "current"))
    }

    @Transactional(noRollbackFor = [ApiException::class])
    fun verifyRecovery(token: String, supportCode: String): RecoveryVerifyResult {
        val row = recoveries.findByTokenHash(Hashes.sha256(token))
            ?: throw ApiException(HttpStatus.BAD_REQUEST, "RECOVERY_INVALID", "This recovery is not valid.")
        if (row.consumedAt != null || !row.expiresAt.isAfter(clock.instant())) {
            throw ApiException(HttpStatus.BAD_REQUEST, "RECOVERY_INVALID", "This recovery is not valid.")
        }
        val expected = Hashes.hmacSha256(properties.otpPepper, supportCode.trim())
        val actual = hexToBytes(row.codeHash)
        if (!Hashes.constantTimeEquals(expected, actual)) {
            row.attempts += 1
            if (row.attempts >= properties.stepUp.maxAttempts) {
                row.consumedAt = clock.instant()
            }
            throw ApiException(HttpStatus.UNAUTHORIZED, "RECOVERY_FAILED", "That support code is not valid.")
        }
        row.consumedAt = clock.instant()
        val user = users.findById(row.userId).orElseThrow()
        val cleared = user.pendingEmail != null
        user.pendingEmail = null
        user.pendingEmailEffectiveAt = null
        user.recoveryRequired = true
        val now = clock.instant()
        val open = sessions.findAllByUserIdAndRevokedAtIsNull(user.id)
        open.forEach {
            it.revokedAt = now
            it.revokeReason = "SUPPORT_RECOVERY"
        }
        val passkey = credentials.countByUserId(user.id) > 0
        audit.append(
            user.id,
            "RECOVERY_SUPPORT_VERIFIED",
            "user",
            user.id.toString(),
            mapOf("sessions" to open.size, "pendingEmailCleared" to cleared, "passkeyStillRequired" to passkey),
        )
        metrics.increment("ato.account.recovery")
        return RecoveryVerifyResult("RECOVERY_VERIFIED", cleared, open.size, passkey)
    }

    fun rejectDowngrade(token: String?) {
        if (!token.isNullOrBlank()) {
            val row = recoveries.findByTokenHash(Hashes.sha256(token))
            if (row != null) {
                audit.append(row.userId, "RECOVERY_DOWNGRADE_BLOCKED", "user", row.userId.toString(), mapOf("reason" to "PASSWORD_WITHOUT_STEP_UP"))
            }
        }
        metrics.increment("ato.account.downgrade_blocked")
        throw ApiException(
            HttpStatus.FORBIDDEN,
            "RECOVERY_DOWNGRADE_BLOCKED",
            "A recovery link cannot set a password or skip step-up. Finish support verification, then sign in and complete step-up.",
        )
    }

    @Scheduled(fixedDelay = 60_000)
    @Transactional
    fun applyDue() {
        val due = users.findByPendingEmailIsNotNullAndPendingEmailEffectiveAtBefore(clock.instant())
        due.forEach { user ->
            val next = user.pendingEmail ?: return@forEach
            val previous = user.email
            user.email = next
            user.previousEmail = previous
            user.pendingEmail = null
            user.pendingEmailEffectiveAt = null
            audit.append(user.id, "EMAIL_CHANGE_APPLIED", "user", user.id.toString(), mapOf("toHash" to Hashes.sha256(next)))
            metrics.increment("ato.account.email_applied")
            notifications.sensitive(
                noticeTo(user, previous),
                "EMAIL_CHANGE_APPLIED",
                "The held sign-in email is now active.",
            )
        }
    }

    private fun issueRevert(userId: UUID, kind: String, previousPasswordHash: String?, previousEmail: String): String {
        val token = Tokens.random()
        reverts.save(
            CredentialRevert(
                userId = userId,
                tokenHash = Hashes.sha256(token),
                kind = kind,
                previousPasswordHash = previousPasswordHash,
                previousEmail = previousEmail,
                expiresAt = clock.instant().plus(properties.account.revertWindow),
                createdAt = clock.instant(),
            ),
        )
        return "${properties.publicBaseUrl.trimEnd('/')}/api/v1/account/revert?token=$token"
    }

    private fun noticeTo(user: UserAccount, email: String): UserAccount = UserAccount(
        id = user.id,
        email = email,
        displayName = user.displayName,
        city = user.city,
        country = user.country,
        createdAt = user.createdAt,
    )

    private fun hexToBytes(hex: String): ByteArray {
        if (hex.length % 2 != 0) return ByteArray(0)
        return ByteArray(hex.length / 2) { index ->
            hex.substring(index * 2, index * 2 + 2).toInt(16).toByte()
        }
    }
}
