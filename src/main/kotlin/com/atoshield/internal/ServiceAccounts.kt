package com.atoshield.internal

import com.atoshield.audit.AuditService
import com.atoshield.common.ApiException
import com.atoshield.common.Hashes
import com.atoshield.common.Tokens
import com.atoshield.config.AtoProperties
import com.atoshield.domain.ServiceCredential
import com.atoshield.domain.ServiceCredentialRepository
import com.atoshield.domain.ServiceToken
import com.atoshield.domain.ServiceTokenRepository
import com.atoshield.guard.RateGuard
import com.atoshield.metrics.SecurityMetrics
import com.atoshield.notify.SecurityMailbox
import com.atoshield.policy.CidrList
import com.atoshield.policy.KeyUsePolicy
import com.atoshield.policy.SecretPatterns
import com.atoshield.policy.StubAsn
import com.atoshield.policy.StubGeoIp
import org.springframework.boot.ApplicationArguments
import org.springframework.boot.ApplicationRunner
import org.springframework.http.HttpStatus
import org.springframework.stereotype.Component
import org.springframework.stereotype.Service
import org.springframework.transaction.annotation.Transactional
import java.time.Clock
import java.time.Duration
import java.util.UUID

data class ServicePrincipal(
    val credentialId: UUID,
    val name: String,
    val scopes: List<String>,
)

data class IssuedServiceToken(
    val token: String,
    val expiresAt: java.time.Instant,
    val scopes: List<String>,
)

@Service
class ServiceAccountService(
    private val credentials: ServiceCredentialRepository,
    private val tokens: ServiceTokenRepository,
    private val rateGuard: RateGuard,
    private val audit: AuditService,
    private val mailbox: SecurityMailbox,
    private val geo: StubGeoIp,
    private val metrics: SecurityMetrics,
    private val properties: AtoProperties,
    private val clock: Clock,
) {
    fun authenticate(rawToken: String): ServicePrincipal? {
        if (!rawToken.startsWith("sat_")) return null
        val row = tokens.findByTokenHash(Hashes.sha256(rawToken)) ?: return null
        if (row.revokedAt != null || !row.expiresAt.isAfter(clock.instant())) return null
        val credential = credentials.findById(row.credentialId).orElse(null) ?: return null
        if (credential.revokedAt != null || !credential.expiresAt.isAfter(clock.instant())) return null
        return ServicePrincipal(credential.id, credential.name, splitScopes(row.scopes))
    }

    @Transactional(noRollbackFor = [ApiException::class])
    fun exchange(secret: String, timestamp: String, signature: String, method: String, path: String, body: String, ip: String, requested: List<String>?): IssuedServiceToken {
        val credential = credentials.findByKeyHash(Hashes.sha256(secret))
        val signatureOk = credential != null && timestampFresh(timestamp) && signatureMatches(secret, timestamp, method, path, body, signature)
        if (!signatureOk || credential == null) {
            metrics.increment("ato.service_key.denied", "reason", "signature")
            throw ApiException(HttpStatus.UNAUTHORIZED, "KEY_SIGNATURE", "The service credential was rejected.")
        }
        val place = geo.lookup(ip)
        val asn = StubAsn.lookup(ip)
        val uses = rateGuard.hit("keyvel:${credential.id}", Duration.ofMinutes(1)).toInt()
        val decision = KeyUsePolicy.evaluate(
            bound = CidrList.isBound(credential.allowedCidrs),
            ipAllowed = CidrList.allows(ip, credential.allowedCidrs),
            revoked = credential.revokedAt != null,
            expired = !credential.expiresAt.isAfter(clock.instant()),
            countryChanged = credential.lastCountry != null && credential.lastCountry != place.country,
            asnChanged = credential.lastAsn != null && credential.lastAsn != asn,
            usesInWindow = uses,
            velocityLimit = properties.serviceAccounts.velocityLimit,
        )
        if (decision.revoke) {
            revoke(credential, decision.code ?: "KEY_REVOKED", ip, place.country, asn)
        }
        if (decision.code != null) {
            audit.append(
                null,
                "SERVICE_KEY_DENIED",
                "service_credential",
                credential.id.toString(),
                mapOf("name" to credential.name, "reason" to decision.code, "ip" to ip, "country" to place.country, "asn" to asn),
            )
            metrics.increment("ato.service_key.denied", "reason", decision.code.lowercase())
            val status = if (decision.code == "KEY_IP_DENIED") HttpStatus.FORBIDDEN else HttpStatus.UNAUTHORIZED
            throw ApiException(status, decision.code, "The service credential was rejected.")
        }
        val granted = grantScopes(credential, requested)
        credential.lastIp = ip
        credential.lastCountry = place.country
        credential.lastAsn = asn
        credential.useCount += 1
        val raw = "sat_" + Tokens.random()
        val expiresAt = clock.instant().plus(properties.serviceAccounts.tokenTtl)
        tokens.save(
            ServiceToken(
                credentialId = credential.id,
                tokenHash = Hashes.sha256(raw),
                scopes = granted.joinToString(","),
                expiresAt = expiresAt,
                createdAt = clock.instant(),
            ),
        )
        audit.append(
            null,
            "SERVICE_TOKEN_ISSUED",
            "service_credential",
            credential.id.toString(),
            mapOf("name" to credential.name, "scopes" to granted, "ip" to ip, "country" to place.country),
        )
        metrics.increment("ato.service_token.issued")
        return IssuedServiceToken(raw, expiresAt, granted)
    }

    @Transactional
    fun revokeNamed(actor: ServicePrincipal, name: String) {
        if ("keys:revoke" !in actor.scopes) {
            throw ApiException(HttpStatus.FORBIDDEN, "SCOPE_DENIED", "This token does not include keys:revoke.")
        }
        val credential = credentials.findByName(name)
            ?: throw ApiException(HttpStatus.NOT_FOUND, "NOT_FOUND", "That credential was not found.")
        revoke(credential, "OPERATOR_REVOKE", actor.name, "", "")
    }

    fun scan(actor: ServicePrincipal, content: String): List<String> {
        if ("secrets:scan" !in actor.scopes) {
            throw ApiException(HttpStatus.FORBIDDEN, "SCOPE_DENIED", "This token does not include secrets:scan.")
        }
        return SecretPatterns.scan(content)
    }

    fun requireScope(actor: ServicePrincipal, scope: String) {
        if (scope !in actor.scopes) {
            throw ApiException(HttpStatus.FORBIDDEN, "SCOPE_DENIED", "This token does not include $scope.")
        }
    }

    private fun revoke(credential: ServiceCredential, reason: String, ip: String, country: String, asn: String) {
        if (credential.revokedAt == null) {
            credential.revokedAt = clock.instant()
        }
        audit.append(
            null,
            "SERVICE_KEY_REVOKED",
            "service_credential",
            credential.id.toString(),
            mapOf("name" to credential.name, "reason" to reason, "ip" to ip, "country" to country, "asn" to asn),
        )
        metrics.increment("ato.service_key.revoked", "reason", reason.lowercase())
        mailbox.send(
            "ato-shield service credential revoked",
            "Credential ${credential.name} was revoked. Reason: $reason. IP: $ip. Country: $country. ASN: $asn. Block further use of this credential, then rotate it.",
        )
    }

    private fun grantScopes(credential: ServiceCredential, requested: List<String>?): List<String> {
        val owned = splitScopes(credential.scopes)
        if (requested == null) return owned
        if (requested.isEmpty() || requested.any { it !in owned }) {
            throw ApiException(HttpStatus.FORBIDDEN, "SCOPE_DENIED", "Requested scopes are not on this credential.")
        }
        return requested.distinct()
    }

    private fun timestampFresh(timestamp: String): Boolean {
        val seconds = timestamp.toLongOrNull() ?: return false
        val skew = kotlin.math.abs(clock.instant().epochSecond - seconds)
        return skew <= properties.serviceAccounts.signatureSkew.seconds
    }

    private fun signatureMatches(secret: String, timestamp: String, method: String, path: String, body: String, presented: String): Boolean {
        val message = "$timestamp\n${method.uppercase()}\n$path\n${Hashes.sha256(body)}"
        val expected = Hashes.hex(Hashes.hmacSha256(secret, message))
        return java.security.MessageDigest.isEqual(expected.toByteArray(), presented.lowercase().toByteArray())
    }

    private fun splitScopes(value: String): List<String> = value.split(",").map { it.trim() }.filter { it.isNotEmpty() }
}

@Component
class ServiceAccountSeeder(
    private val credentials: ServiceCredentialRepository,
    private val properties: AtoProperties,
    private val clock: Clock,
) : ApplicationRunner {
    override fun run(args: ApplicationArguments) {
        properties.serviceAccounts.keys.filter { it.name.isNotBlank() && it.secret.isNotBlank() }.forEach { key ->
            val existing = credentials.findByName(key.name)
            if (existing == null) {
                credentials.save(
                    ServiceCredential(
                        name = key.name,
                        keyHash = Hashes.sha256(key.secret),
                        scopes = key.scopes,
                        allowedCidrs = key.allowedCidrs,
                        createdAt = clock.instant(),
                        expiresAt = clock.instant().plus(Duration.ofDays(3650)),
                    ),
                )
            } else {
                existing.keyHash = Hashes.sha256(key.secret)
                existing.scopes = key.scopes
                existing.allowedCidrs = key.allowedCidrs
                existing.expiresAt = clock.instant().plus(Duration.ofDays(3650))
                credentials.save(existing)
            }
        }
    }
}
