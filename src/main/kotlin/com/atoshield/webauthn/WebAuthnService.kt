package com.atoshield.webauthn

import com.atoshield.audit.AuditService
import com.atoshield.auth.DealerPrincipal
import com.atoshield.common.ApiException
import com.atoshield.config.AtoProperties
import com.atoshield.domain.UserAccountRepository
import com.atoshield.domain.WebAuthnChallenge
import com.atoshield.domain.WebAuthnChallengeRepository
import com.atoshield.domain.WebAuthnCredential
import com.atoshield.domain.WebAuthnCredentialRepository
import com.atoshield.notify.NotificationService
import com.atoshield.stepup.StepUpService
import com.webauthn4j.WebAuthnManager
import com.webauthn4j.converter.util.ObjectConverter
import com.webauthn4j.credential.CredentialRecordImpl
import com.webauthn4j.data.AuthenticationParameters
import com.webauthn4j.data.RegistrationParameters
import com.webauthn4j.data.attestation.AttestationObject
import com.webauthn4j.data.client.Origin
import com.webauthn4j.data.client.challenge.DefaultChallenge
import com.webauthn4j.server.ServerProperty
import org.springframework.http.HttpStatus
import org.springframework.stereotype.Service
import org.springframework.transaction.annotation.Transactional
import java.nio.ByteBuffer
import java.time.Clock
import java.time.Duration
import java.util.Base64
import java.util.UUID

@Service
class WebAuthnService(
    private val users: UserAccountRepository,
    private val credentials: WebAuthnCredentialRepository,
    private val challenges: WebAuthnChallengeRepository,
    private val stepUp: StepUpService,
    private val notifications: NotificationService,
    private val audit: AuditService,
    private val properties: AtoProperties,
    private val clock: Clock,
) {
    private val manager = WebAuthnManager.createNonStrictWebAuthnManager()
    private val converter = ObjectConverter()

    @Transactional
    fun beginRegistration(principal: DealerPrincipal): Map<String, Any> {
        stepUp.requireFresh(principal)
        val user = users.findById(principal.userId).orElseThrow()
        val challenge = DefaultChallenge()
        val encoded = b64(challenge.value)
        challenges.save(
            WebAuthnChallenge(
                userId = user.id,
                challenge = encoded,
                ceremony = "REGISTRATION",
                expiresAt = clock.instant().plus(Duration.ofMinutes(5)),
            ),
        )
        return mapOf(
            "rp" to mapOf("id" to properties.webauthn.rpId, "name" to properties.webauthn.rpName),
            "user" to mapOf(
                "id" to b64(userHandle(user.id)),
                "name" to user.email,
                "displayName" to user.displayName,
            ),
            "challenge" to encoded,
            "pubKeyCredParams" to listOf(
                mapOf("type" to "public-key", "alg" to -7),
                mapOf("type" to "public-key", "alg" to -257),
            ),
            "timeout" to 60_000,
            "attestation" to "none",
            "authenticatorSelection" to mapOf(
                "residentKey" to "preferred",
                "userVerification" to "preferred",
            ),
        )
    }

    @Transactional
    fun finishRegistration(principal: DealerPrincipal, json: String) {
        stepUp.requireFresh(principal)
        val parsed = try {
            manager.parseRegistrationResponseJSON(json)
        } catch (ex: Exception) {
            throw invalid()
        }
        val challengeBytes = parsed.collectedClientData?.challenge?.value ?: throw invalid()
        val stored = challenges.findFirstByUserIdAndChallengeAndCeremonyAndConsumedAtIsNull(
            principal.userId,
            b64(challengeBytes),
            "REGISTRATION",
        ) ?: throw invalid()
        if (!stored.expiresAt.isAfter(clock.instant())) throw invalid()
        stored.consumedAt = clock.instant()
        val serverProperty = ServerProperty(Origin.create(properties.webauthn.origin), properties.webauthn.rpId, DefaultChallenge(stored.challenge))
        try {
            manager.verify(parsed, RegistrationParameters(serverProperty, null, false, true))
        } catch (ex: Exception) {
            throw invalid()
        }
        val attested = parsed.attestationObject?.authenticatorData?.attestedCredentialData ?: throw invalid()
        val encodedId = b64(attested.credentialId)
        if (credentials.findByCredentialIdB64(encodedId) != null) {
            throw ApiException(HttpStatus.CONFLICT, "PASSKEY_EXISTS", "This passkey is already enrolled.")
        }
        credentials.save(
            WebAuthnCredential(
                userId = principal.userId,
                credentialIdB64 = encodedId,
                attestationObject = parsed.attestationObjectBytes ?: throw invalid(),
                signCount = parsed.attestationObject?.authenticatorData?.signCount ?: 0,
                createdAt = clock.instant(),
            ),
        )
        audit.append(principal.userId, "PASSKEY_ENROLLED", "user", principal.userId.toString(), mapOf("credential" to encodedId.take(16)))
        val enrolled = users.findById(principal.userId).orElseThrow()
        notifications.mfaChanged(enrolled, "A passkey was enrolled on this dealer account.")
    }

    @Transactional
    fun beginAssertion(principal: DealerPrincipal): Map<String, Any> {
        val creds = credentials.findByUserId(principal.userId)
        if (creds.isEmpty()) {
            throw ApiException(HttpStatus.CONFLICT, "NO_PASSKEY", "No passkey is enrolled. Use the email code.")
        }
        val challenge = DefaultChallenge()
        val encoded = b64(challenge.value)
        challenges.save(
            WebAuthnChallenge(
                userId = principal.userId,
                challenge = encoded,
                ceremony = "ASSERTION",
                expiresAt = clock.instant().plus(Duration.ofMinutes(5)),
            ),
        )
        return mapOf(
            "challenge" to encoded,
            "timeout" to 60_000,
            "rpId" to properties.webauthn.rpId,
            "userVerification" to "preferred",
            "allowCredentials" to creds.map { mapOf("type" to "public-key", "id" to it.credentialIdB64) },
        )
    }

    @Transactional
    fun finishAssertion(principal: DealerPrincipal, json: String): String {
        val parsed = try {
            manager.parseAuthenticationResponseJSON(json)
        } catch (ex: Exception) {
            throw invalid()
        }
        val credentialId = parsed.credentialId ?: throw invalid()
        val stored = credentials.findByCredentialIdB64(b64(credentialId)) ?: throw invalid()
        if (stored.userId != principal.userId) throw invalid()
        val challengeBytes = parsed.collectedClientData?.challenge?.value ?: throw invalid()
        val challenge = challenges.findFirstByUserIdAndChallengeAndCeremonyAndConsumedAtIsNull(
            principal.userId,
            b64(challengeBytes),
            "ASSERTION",
        ) ?: throw invalid()
        if (!challenge.expiresAt.isAfter(clock.instant())) throw invalid()
        challenge.consumedAt = clock.instant()
        val attestation = converter.cborConverter.readValue(stored.attestationObject, AttestationObject::class.java) ?: throw invalid()
        val record = CredentialRecordImpl(attestation, null, null, null)
        record.counter = stored.signCount
        val serverProperty = ServerProperty(Origin.create(properties.webauthn.origin), properties.webauthn.rpId, DefaultChallenge(challenge.challenge))
        try {
            manager.verify(
                parsed,
                AuthenticationParameters(serverProperty, record, listOf(credentialId), false, true),
            )
        } catch (ex: Exception) {
            throw invalid()
        }
        stored.signCount = record.counter
        return stepUp.markPasskey(principal).sessionToken
    }

    private fun invalid(): ApiException =
        ApiException(HttpStatus.BAD_REQUEST, "WEBAUTHN_INVALID", "Passkey verification failed.")

    private fun b64(bytes: ByteArray): String =
        Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)

    private fun userHandle(userId: UUID): ByteArray =
        ByteBuffer.allocate(16).putLong(userId.mostSignificantBits).putLong(userId.leastSignificantBits).array()
}
