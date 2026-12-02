package com.atoshield.risk

import com.atoshield.config.AtoProperties
import com.atoshield.domain.RiskAssessment
import com.atoshield.domain.RiskAssessmentRepository
import com.atoshield.domain.TrustedDeviceRepository
import com.atoshield.domain.UserAccount
import com.atoshield.metrics.SecurityMetrics
import com.atoshield.policy.GeoPlace
import com.atoshield.policy.IpReputation
import com.atoshield.policy.RiskInput
import com.atoshield.policy.RiskResult
import com.atoshield.policy.RiskScorer
import com.atoshield.policy.StubGeoIp
import com.fasterxml.jackson.databind.ObjectMapper
import org.springframework.stereotype.Service
import java.time.Clock
import java.util.UUID

@Service
class RiskService(
    private val devices: TrustedDeviceRepository,
    private val assessments: RiskAssessmentRepository,
    private val geoIp: StubGeoIp,
    private val reputation: IpReputation,
    private val properties: AtoProperties,
    private val clock: Clock,
    private val metrics: SecurityMetrics,
    private val objectMapper: ObjectMapper,
) {
    fun place(ip: String): GeoPlace = geoIp.lookup(ip)

    fun assess(
        user: UserAccount,
        ip: String,
        fingerprint: String,
        pwnedPassword: Boolean,
        distributedIps: Boolean,
        accountFailurePressure: Boolean,
        subnetStuffing: Boolean,
    ): RiskResult {
        val place = geoIp.lookup(ip)
        val knownDevice = devices.findByUserIdAndFingerprint(user.id, fingerprint) != null
        val result = RiskScorer.score(
            RiskInput(
                accountCountry = user.country,
                currentCountry = place.country,
                currentKnown = place.known,
                currentLat = place.latitude,
                currentLon = place.longitude,
                deviceKnown = knownDevice,
                hasAnyDevice = devices.countByUserId(user.id) > 0,
                previousCountry = user.lastAuthCountry,
                previousLat = user.lastAuthLat,
                previousLon = user.lastAuthLon,
                previousAt = user.lastAuthAt,
                now = clock.instant(),
                ipReputation = reputation.score(ip),
                distributedIps = distributedIps,
                accountFailurePressure = accountFailurePressure,
                subnetStuffing = subnetStuffing,
                pwnedPassword = pwnedPassword,
                recoveryRequired = user.recoveryRequired,
            ),
            properties.risk.stepUpAt,
            properties.risk.strongAt,
            properties.risk.impossibleTravelKmh,
        )
        metrics.recordRisk(result.score)
        metrics.increment("ato.risk.decisions", "decision", result.decision)
        if (result.flagged) {
            metrics.increment("ato.risk.flagged", "source", "login")
        }
        return result
    }

    fun save(userId: UUID, sessionId: UUID, result: RiskResult) {
        assessments.save(
            RiskAssessment(
                userId = userId,
                sessionId = sessionId,
                score = result.score,
                decision = result.decision,
                flagged = result.flagged,
                signalsJson = objectMapper.writeValueAsString(result.signals),
                createdAt = clock.instant(),
            ),
        )
    }
}
