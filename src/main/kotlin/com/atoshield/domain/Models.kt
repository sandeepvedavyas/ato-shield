package com.atoshield.domain

import jakarta.persistence.Column
import jakarta.persistence.Entity
import jakarta.persistence.Id
import jakarta.persistence.Table
import java.time.Instant
import java.util.UUID

object SessionStatus {
    const val PENDING = "PENDING_STEP_UP"
    const val ACTIVE = "ACTIVE"
}

object Decisions {
    const val ALLOW = "ALLOW"
    const val STEP_UP = "STEP_UP"
    const val STEP_UP_STRONG = "STEP_UP_STRONG"
}

object ListingStatus {
    const val PUBLISHED = "PUBLISHED"
    const val QUARANTINED = "QUARANTINED"
}

@Entity
@Table(name = "users")
class UserAccount(
    @Id
    val id: UUID = UUID.randomUUID(),
    @Column(nullable = false, unique = true, length = 320)
    var email: String = "",
    @Column(nullable = false, length = 255)
    var passwordHash: String = "",
    @Column(nullable = false, length = 120)
    var displayName: String = "",
    @Column(nullable = false, length = 120)
    var city: String = "",
    @Column(nullable = false, length = 8)
    var country: String = "",
    @Column(length = 34)
    var payoutIban: String? = null,
    @Column(length = 34)
    var pendingIban: String? = null,
    var pendingIbanEffectiveAt: Instant? = null,
    @Column(nullable = false)
    var recoveryRequired: Boolean = false,
    @Column(length = 320)
    var pendingEmail: String? = null,
    var pendingEmailEffectiveAt: Instant? = null,
    @Column(length = 320)
    var previousEmail: String? = null,
    var lastAuthAt: Instant? = null,
    @Column(length = 64)
    var lastAuthIp: String? = null,
    @Column(length = 8)
    var lastAuthCountry: String? = null,
    var lastAuthLat: Double? = null,
    var lastAuthLon: Double? = null,
    @Column(nullable = false)
    var createdAt: Instant = Instant.EPOCH,
)

@Entity
@Table(name = "sessions")
class AuthSession(
    @Id
    val id: UUID = UUID.randomUUID(),
    @Column(nullable = false)
    val userId: UUID = UUID.randomUUID(),
    @Column(nullable = false, unique = true, length = 64)
    var tokenHash: String = "",
    @Column(nullable = false, length = 200)
    val deviceFingerprint: String = "",
    @Column(nullable = false, length = 64)
    val ip: String = "",
    @Column(nullable = false, length = 8)
    val country: String = "",
    @Column(nullable = false, length = 400)
    val userAgent: String = "",
    @Column(nullable = false, length = 32)
    var status: String = SessionStatus.PENDING,
    @Column(nullable = false)
    val createdAt: Instant = Instant.EPOCH,
    @Column(nullable = false)
    val expiresAt: Instant = Instant.EPOCH,
    var revokedAt: Instant? = null,
    var stepUpUntil: Instant? = null,
    @Column(length = 64)
    var stepUpPurpose: String? = null,
    @Column(nullable = false, length = 64)
    var csrfTokenHash: String = "",
    @Column(length = 64)
    var revokeReason: String? = null,
    var revokedBy: UUID? = null,
)

@Entity
@Table(name = "devices")
class TrustedDevice(
    @Id
    val id: UUID = UUID.randomUUID(),
    @Column(nullable = false)
    val userId: UUID = UUID.randomUUID(),
    @Column(nullable = false, length = 200)
    val fingerprint: String = "",
    @Column(nullable = false, length = 64)
    val firstIp: String = "",
    @Column(nullable = false, length = 8)
    val firstCountry: String = "",
    @Column(nullable = false)
    val firstSeenAt: Instant = Instant.EPOCH,
    @Column(nullable = false)
    var lastSeenAt: Instant = Instant.EPOCH,
)

@Entity
@Table(name = "risk_assessments")
class RiskAssessment(
    @Id
    val id: UUID = UUID.randomUUID(),
    val userId: UUID? = null,
    val sessionId: UUID? = null,
    @Column(nullable = false)
    val score: Int = 0,
    @Column(nullable = false, length = 32)
    val decision: String = Decisions.ALLOW,
    @Column(nullable = false)
    val flagged: Boolean = false,
    @Column(nullable = false, length = 4000)
    val signalsJson: String = "[]",
    @Column(nullable = false)
    val createdAt: Instant = Instant.EPOCH,
)

@Entity
@Table(name = "step_up_challenges")
class StepUpChallenge(
    @Id
    val id: UUID = UUID.randomUUID(),
    @Column(nullable = false)
    val userId: UUID = UUID.randomUUID(),
    @Column(nullable = false)
    val sessionId: UUID = UUID.randomUUID(),
    @Column(nullable = false, length = 32)
    val method: String = "EMAIL_OTP",
    @Column(nullable = false, length = 64)
    val purpose: String = "LOGIN",
    @Column(length = 64)
    val codeHash: String? = null,
    @Column(nullable = false)
    var attempts: Int = 0,
    @Column(nullable = false)
    val expiresAt: Instant = Instant.EPOCH,
    var consumedAt: Instant? = null,
    @Column(nullable = false)
    var succeeded: Boolean = false,
    @Column(nullable = false)
    val createdAt: Instant = Instant.EPOCH,
)

@Entity
@Table(name = "recovery_tokens")
class RecoveryToken(
    @Id
    val id: UUID = UUID.randomUUID(),
    @Column(nullable = false)
    val userId: UUID = UUID.randomUUID(),
    @Column(nullable = false, unique = true, length = 64)
    val tokenHash: String = "",
    @Column(nullable = false)
    val expiresAt: Instant = Instant.EPOCH,
    var consumedAt: Instant? = null,
    @Column(nullable = false)
    val createdAt: Instant = Instant.EPOCH,
)

@Entity
@Table(name = "listings")
class Listing(
    @Id
    val id: UUID = UUID.randomUUID(),
    @Column(nullable = false)
    val dealerId: UUID = UUID.randomUUID(),
    @Column(nullable = false, length = 160)
    var title: String = "",
    @Column(nullable = false, length = 4000)
    var description: String = "",
    @Column(nullable = false, length = 64)
    var descriptionHash: String = "",
    @Column(nullable = false)
    var priceCents: Int = 0,
    @Column(nullable = false, length = 3)
    var currency: String = "EUR",
    @Column(nullable = false, length = 32)
    var status: String = ListingStatus.PUBLISHED,
    @Column(length = 500)
    var scamReasons: String? = null,
    @Column(nullable = false)
    val createdAt: Instant = Instant.EPOCH,
)

@Entity
@Table(name = "audit_log")
class AuditRecord(
    @Id
    val seq: Long = 0,
    @Column(nullable = false, length = 64)
    val prevHash: String = "",
    @Column(nullable = false, length = 64)
    val hash: String = "",
    @Column(nullable = false)
    val occurredAt: Instant = Instant.EPOCH,
    val actorId: UUID? = null,
    @Column(nullable = false, length = 80)
    val action: String = "",
    @Column(nullable = false, length = 80)
    val resourceType: String = "",
    @Column(length = 80)
    val resourceId: String? = null,
    @Column(nullable = false, length = 4000)
    val payload: String = "",
)

@Entity
@Table(name = "credential_reverts")
class CredentialRevert(
    @Id
    val id: UUID = UUID.randomUUID(),
    @Column(nullable = false)
    val userId: UUID = UUID.randomUUID(),
    @Column(nullable = false, unique = true, length = 64)
    val tokenHash: String = "",
    @Column(nullable = false, length = 32)
    val kind: String = "",
    @Column(length = 255)
    val previousPasswordHash: String? = null,
    @Column(length = 320)
    val previousEmail: String? = null,
    @Column(nullable = false)
    val expiresAt: Instant = Instant.EPOCH,
    var consumedAt: Instant? = null,
    @Column(nullable = false)
    val createdAt: Instant = Instant.EPOCH,
)

@Entity
@Table(name = "support_recoveries")
class SupportRecovery(
    @Id
    val id: UUID = UUID.randomUUID(),
    @Column(nullable = false)
    val userId: UUID = UUID.randomUUID(),
    @Column(nullable = false, unique = true, length = 64)
    val tokenHash: String = "",
    @Column(nullable = false, length = 64)
    val codeHash: String = "",
    @Column(nullable = false)
    var attempts: Int = 0,
    @Column(nullable = false)
    val expiresAt: Instant = Instant.EPOCH,
    var consumedAt: Instant? = null,
    @Column(nullable = false)
    val createdAt: Instant = Instant.EPOCH,
)

@Entity
@Table(name = "service_credentials")
class ServiceCredential(
    @Id
    val id: UUID = UUID.randomUUID(),
    @Column(nullable = false, unique = true, length = 80)
    var name: String = "",
    @Column(nullable = false, unique = true, length = 64)
    var keyHash: String = "",
    @Column(nullable = false, length = 400)
    var scopes: String = "",
    @Column(nullable = false, length = 500)
    var allowedCidrs: String = "",
    @Column(nullable = false)
    var createdAt: Instant = Instant.EPOCH,
    @Column(nullable = false)
    var expiresAt: Instant = Instant.EPOCH,
    var revokedAt: Instant? = null,
    @Column(length = 64)
    var lastIp: String? = null,
    @Column(length = 8)
    var lastCountry: String? = null,
    @Column(length = 32)
    var lastAsn: String? = null,
    @Column(nullable = false)
    var useCount: Int = 0,
)

@Entity
@Table(name = "service_tokens")
class ServiceToken(
    @Id
    val id: UUID = UUID.randomUUID(),
    @Column(nullable = false)
    val credentialId: UUID = UUID.randomUUID(),
    @Column(nullable = false, unique = true, length = 64)
    val tokenHash: String = "",
    @Column(nullable = false, length = 400)
    val scopes: String = "",
    @Column(nullable = false)
    val expiresAt: Instant = Instant.EPOCH,
    var revokedAt: Instant? = null,
    @Column(nullable = false)
    val createdAt: Instant = Instant.EPOCH,
)

@Entity
@Table(name = "csp_reports")
class CspReport(
    @Id
    val id: UUID = UUID.randomUUID(),
    val listingId: UUID? = null,
    @Column(nullable = false, length = 500)
    val documentUri: String = "",
    @Column(nullable = false, length = 200)
    val violatedDirective: String = "",
    @Column(length = 500)
    val blockedUri: String? = null,
    @Column(nullable = false, length = 64)
    val sourceIp: String = "",
    @Column(nullable = false)
    val createdAt: Instant = Instant.EPOCH,
)

@Entity
@Table(name = "webauthn_credentials")
class WebAuthnCredential(
    @Id
    val id: UUID = UUID.randomUUID(),
    @Column(nullable = false)
    val userId: UUID = UUID.randomUUID(),
    @Column(name = "credential_id_b64", nullable = false, unique = true, length = 512)
    val credentialIdB64: String = "",
    @Column(nullable = false)
    val attestationObject: ByteArray = ByteArray(0),
    @Column(nullable = false)
    var signCount: Long = 0,
    @Column(nullable = false)
    val createdAt: Instant = Instant.EPOCH,
)

@Entity
@Table(name = "webauthn_challenges")
class WebAuthnChallenge(
    @Id
    val id: UUID = UUID.randomUUID(),
    @Column(nullable = false)
    val userId: UUID = UUID.randomUUID(),
    @Column(nullable = false, length = 200)
    val challenge: String = "",
    @Column(nullable = false, length = 32)
    val ceremony: String = "",
    @Column(nullable = false)
    val expiresAt: Instant = Instant.EPOCH,
    var consumedAt: Instant? = null,
)
