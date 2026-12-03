package com.atoshield.domain

import org.springframework.data.domain.Pageable
import org.springframework.data.jpa.repository.JpaRepository
import java.time.Instant
import java.util.UUID

interface UserAccountRepository : JpaRepository<UserAccount, UUID> {
    fun findByEmail(email: String): UserAccount?

    fun findByPendingIbanIsNotNullAndPendingIbanEffectiveAtBefore(instant: Instant): List<UserAccount>

    fun findByPendingEmailIsNotNullAndPendingEmailEffectiveAtBefore(instant: Instant): List<UserAccount>
}

interface AuthSessionRepository : JpaRepository<AuthSession, UUID> {
    fun findByTokenHash(tokenHash: String): AuthSession?

    fun findAllByUserIdAndRevokedAtIsNull(userId: UUID): List<AuthSession>
}

interface TrustedDeviceRepository : JpaRepository<TrustedDevice, UUID> {
    fun findByUserIdAndFingerprint(userId: UUID, fingerprint: String): TrustedDevice?

    fun countByUserId(userId: UUID): Long
}

interface RiskAssessmentRepository : JpaRepository<RiskAssessment, UUID> {
    fun findByUserIdOrderByCreatedAtDesc(userId: UUID, pageable: Pageable): List<RiskAssessment>
}

interface StepUpChallengeRepository : JpaRepository<StepUpChallenge, UUID> {
    fun findFirstBySessionIdAndSucceededTrueOrderByCreatedAtDesc(sessionId: UUID): StepUpChallenge?
}

interface CredentialRevertRepository : JpaRepository<CredentialRevert, UUID> {
    fun findByTokenHash(tokenHash: String): CredentialRevert?
}

interface SupportRecoveryRepository : JpaRepository<SupportRecovery, UUID> {
    fun findByTokenHash(tokenHash: String): SupportRecovery?
}

interface ServiceCredentialRepository : JpaRepository<ServiceCredential, UUID> {
    fun findByName(name: String): ServiceCredential?

    fun findByKeyHash(keyHash: String): ServiceCredential?
}

interface ServiceTokenRepository : JpaRepository<ServiceToken, UUID> {
    fun findByTokenHash(tokenHash: String): ServiceToken?
}

interface CspReportRepository : JpaRepository<CspReport, UUID>

interface RecoveryTokenRepository : JpaRepository<RecoveryToken, UUID> {
    fun findByTokenHash(tokenHash: String): RecoveryToken?
}

interface ListingRepository : JpaRepository<Listing, UUID> {
    fun findByDealerIdOrderByCreatedAtDesc(dealerId: UUID): List<Listing>

    fun findByStatus(status: String): List<Listing>

    fun countByDescriptionHashAndIdNot(descriptionHash: String, id: UUID): Long

    fun countByDescriptionHash(descriptionHash: String): Long
}

interface AuditRecordRepository : JpaRepository<AuditRecord, Long> {
    fun findAllByOrderBySeqAsc(): List<AuditRecord>

    fun findByActorIdOrderBySeqDesc(actorId: UUID, pageable: Pageable): List<AuditRecord>
}

interface WebAuthnCredentialRepository : JpaRepository<WebAuthnCredential, UUID> {
    fun findByCredentialIdB64(credentialIdB64: String): WebAuthnCredential?

    fun findByUserId(userId: UUID): List<WebAuthnCredential>

    fun countByUserId(userId: UUID): Long
}

interface WebAuthnChallengeRepository : JpaRepository<WebAuthnChallenge, UUID> {
    fun findFirstByUserIdAndChallengeAndCeremonyAndConsumedAtIsNull(
        userId: UUID,
        challenge: String,
        ceremony: String,
    ): WebAuthnChallenge?
}
