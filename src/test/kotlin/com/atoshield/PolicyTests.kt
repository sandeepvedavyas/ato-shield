package com.atoshield

import com.atoshield.audit.AuditChain
import com.atoshield.audit.AuditRow
import com.atoshield.common.Hashes
import com.atoshield.hibp.HibpRangeParser
import com.atoshield.hibp.OfflinePwnedPasswordChecker
import com.atoshield.hibp.RemoteHibpClient
import com.atoshield.policy.GeoMath
import com.atoshield.policy.Iban
import com.atoshield.policy.PriceAnomalyPolicy
import com.atoshield.policy.ProgressiveDelay
import com.atoshield.policy.RateLimitPolicy
import com.atoshield.policy.RiskInput
import com.atoshield.policy.RiskScorer
import com.atoshield.policy.StepUpMethods
import com.atoshield.policy.StuffingHeuristics
import com.atoshield.policy.StuffingSnapshot
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.springframework.web.client.RestClient
import java.net.InetSocketAddress
import java.time.Instant
import java.util.concurrent.atomic.AtomicReference
import com.sun.net.httpserver.HttpServer

class PolicyTests {
    @Test
    fun progressiveDelayStaysOnThePairAndIsCapped() {
        assertEquals(0, ProgressiveDelay.millis(0, 150, 2000))
        assertEquals(150, ProgressiveDelay.millis(1, 150, 2000))
        assertEquals(300, ProgressiveDelay.millis(2, 150, 2000))
        assertEquals(600, ProgressiveDelay.millis(3, 150, 2000))
        assertEquals(2000, ProgressiveDelay.millis(20, 150, 2000))
    }

    @Test
    fun accountCounterDoesNotHardLockBelowTheCeiling() {
        assertEquals(null, RateLimitPolicy.blockCode(1, 3, 40, ipLimit = 40, pairLimit = 8, accountCeiling = 200))
        assertEquals("RATE_LIMIT_PAIR", RateLimitPolicy.blockCode(1, 8, 8, 40, 8, 200))
        assertEquals("RATE_LIMIT_IP", RateLimitPolicy.blockCode(41, 0, 0, 40, 8, 200))
        assertEquals("RATE_LIMIT_ACCOUNT", RateLimitPolicy.blockCode(1, 0, 200, 40, 8, 200))
    }

    @Test
    fun stuffingBlocksTheIpButManyIpsOnlyForceStepUp() {
        val manyNames = StuffingHeuristics.evaluate(
            StuffingSnapshot(8, 8, 0, 1),
            distinctUsernameThreshold = 8,
            failureRatioThreshold = 0.85,
            minAttemptsForRatio = 12,
            distinctIpThreshold = 6,
        )
        assertTrue(manyNames.blockIp)
        assertTrue(manyNames.reasons.contains("MANY_USERNAMES_PER_IP"))
        assertFalse(manyNames.forceStepUp)

        val ratio = StuffingHeuristics.evaluate(
            StuffingSnapshot(2, 11, 1, 1),
            8, 0.85, 12, 6,
        )
        assertTrue(ratio.blockIp)
        assertTrue(ratio.reasons.contains("HIGH_FAILURE_RATIO"))

        val distributed = StuffingHeuristics.evaluate(
            StuffingSnapshot(1, 1, 0, 6),
            8, 0.85, 12, 6,
        )
        assertFalse(distributed.blockIp)
        assertTrue(distributed.forceStepUp)
    }

    @Test
    fun geraToSaoPauloIsImpossibleAMinuteLater() {
        val km = GeoMath.kilometers(50.8806, 12.0819, -23.5505, -46.6333)
        assertTrue(km > 9000)
        val now = Instant.parse("2026-09-15T08:01:00Z")
        val result = RiskScorer.score(
            RiskInput(
                accountCountry = "DE",
                currentCountry = "BR",
                currentKnown = true,
                currentLat = -23.5505,
                currentLon = -46.6333,
                deviceKnown = false,
                hasAnyDevice = true,
                previousCountry = "DE",
                previousLat = 50.8806,
                previousLon = 12.0819,
                previousAt = Instant.parse("2026-09-15T08:00:00Z"),
                now = now,
                ipReputation = 85,
                distributedIps = false,
                accountFailurePressure = false,
                subnetStuffing = true,
                pwnedPassword = false,
                recoveryRequired = false,
            ),
            stepUpAt = 30,
            strongAt = 60,
            travelKmh = 900,
        )
        assertTrue(result.score >= 60)
        assertEquals("STEP_UP_STRONG", result.decision)
        assertTrue(result.flagged)
        val codes = result.signals.map { it.code }
        assertTrue(codes.containsAll(listOf("NEW_DEVICE", "NEW_COUNTRY", "IMPOSSIBLE_TRAVEL", "IP_REPUTATION_HIGH", "SUBNET_STUFFING")))
    }

    @Test
    fun sameDeviceInGeraIsAllowed() {
        val result = RiskScorer.score(
            RiskInput(
                accountCountry = "DE",
                currentCountry = "DE",
                currentKnown = true,
                currentLat = 50.8806,
                currentLon = 12.0819,
                deviceKnown = true,
                hasAnyDevice = true,
                previousCountry = "DE",
                previousLat = 50.8806,
                previousLon = 12.0819,
                previousAt = Instant.parse("2026-09-15T08:00:00Z"),
                now = Instant.parse("2026-09-15T08:05:00Z"),
                ipReputation = 5,
                distributedIps = false,
                accountFailurePressure = false,
                subnetStuffing = false,
                pwnedPassword = false,
                recoveryRequired = false,
            ),
            30, 60, 900,
        )
        assertEquals(0, result.score)
        assertEquals("ALLOW", result.decision)
    }

    @Test
    fun pwnedPasswordForcesStepUpWithoutALockoutDecision() {
        val result = RiskScorer.score(home().copy(pwnedPassword = true), 30, 60, 900)
        assertEquals("STEP_UP", result.decision)
        assertTrue(result.signals.any { it.code == "PWNED_PASSWORD" })
    }

    @Test
    fun ibanChecksumAndPriceDrop() {
        assertTrue(Iban.isValid("DE89370400440532013000"))
        assertFalse(Iban.isValid("DE00370400440532013000"))
        assertTrue(PriceAnomalyPolicy.excessiveDrop(1_890_000, 10_000, 0.5))
        assertFalse(PriceAnomalyPolicy.excessiveDrop(1_890_000, 1_700_000, 0.5))
    }

    @Test
    fun passkeyIsOfferedWhenEnrolledAndCanBeRequired() {
        assertEquals(listOf("EMAIL_OTP"), StepUpMethods.available(false, true, true))
        assertEquals(listOf("PASSKEY", "EMAIL_OTP"), StepUpMethods.available(true, true, false))
        assertEquals(listOf("PASSKEY"), StepUpMethods.available(true, true, true))
    }

    @Test
    fun auditChainDetectsATamperedPayload() {
        val t0 = Instant.parse("2026-09-15T08:00:00Z")
        val first = row(1, AuditChain.GENESIS, t0, "USER_REGISTERED", """{"city":"Gera"}""")
        val second = row(2, first.hash, t0.plusSeconds(5), "LOGIN_SUCCEEDED", """{"country":"DE"}""")
        assertTrue(AuditChain.verify(listOf(first, second)).valid)
        val tampered = second.copy(payload = """{"country":"BR"}""")
        val broken = AuditChain.verify(listOf(first, tampered))
        assertFalse(broken.valid)
        assertEquals(2, broken.brokenAt)
    }

    @Test
    fun hibpParserIgnoresPaddingAndRemoteSendsAddPadding() {
        val body = """
            1E4C9B93F3F0682250B6CF8331B7EE68FD8:3
            00000000000000000000000000000000000:0
            FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF:0
        """.trimIndent()
        assertEquals(3, HibpRangeParser.matchCount(body, "1E4C9B93F3F0682250B6CF8331B7EE68FD8"))
        assertEquals(0, HibpRangeParser.matchCount(body, "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"))
        assertEquals("5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8", Hashes.sha1Upper("password"))

        val seen = AtomicReference<String>()
        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        server.createContext("/range/") { exchange ->
            seen.set(exchange.requestHeaders.getFirst("Add-Padding"))
            val payload = body.toByteArray()
            exchange.sendResponseHeaders(200, payload.size.toLong())
            exchange.responseBody.use { it.write(payload) }
        }
        server.start()
        try {
            val client = RemoteHibpClient(RestClient.builder().baseUrl("http://127.0.0.1:${server.address.port}").build())
            val result = client.check("password")
            assertEquals("true", seen.get())
            assertTrue(result.pwned)
            assertEquals(3, result.count)
        } finally {
            server.stop(0)
        }

        val offline = OfflinePwnedPasswordChecker()
        assertTrue(offline.check("qwertyuiop12").pwned)
        assertFalse(offline.check("Gera-Stable-Horse-92").pwned)
    }

    private fun home() = RiskInput(
        accountCountry = "DE",
        currentCountry = "DE",
        currentKnown = true,
        currentLat = 50.8806,
        currentLon = 12.0819,
        deviceKnown = true,
        hasAnyDevice = true,
        previousCountry = "DE",
        previousLat = 50.8806,
        previousLon = 12.0819,
        previousAt = Instant.parse("2026-09-15T08:00:00Z"),
        now = Instant.parse("2026-09-15T08:05:00Z"),
        ipReputation = 5,
        distributedIps = false,
        accountFailurePressure = false,
        subnetStuffing = false,
        pwnedPassword = false,
        recoveryRequired = false,
    )

    private fun row(seq: Long, prev: String, at: Instant, action: String, payload: String): AuditRow {
        val hash = AuditChain.hash(seq, prev, at, "actor", action, "user", "id", payload)
        return AuditRow(seq, prev, hash, at, "actor", action, "user", "id", payload)
    }
}
