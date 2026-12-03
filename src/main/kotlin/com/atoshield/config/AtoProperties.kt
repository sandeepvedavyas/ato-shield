package com.atoshield.config

import org.springframework.boot.context.properties.ConfigurationProperties
import java.time.Duration

@ConfigurationProperties(prefix = "ato")
data class AtoProperties(
    val publicBaseUrl: String = "http://localhost:18088",
    val trustClientIpHeader: Boolean = false,
    val clientIpHeader: String = "X-Client-Ip",
    val mailFrom: String = "ato-shield@localhost",
    val password: Password = Password(),
    val delay: Delay = Delay(),
    val rateLimit: RateLimit = RateLimit(),
    val stuffing: Stuffing = Stuffing(),
    val risk: Risk = Risk(),
    val stepUp: StepUp = StepUp(),
    val payout: Payout = Payout(),
    val account: Account = Account(),
    val cookies: Cookies = Cookies(),
    val alerts: Alerts = Alerts(),
    val serviceAccounts: ServiceAccounts = ServiceAccounts(),
    val market: Market = Market(),
    val hibp: Hibp = Hibp(),
    val ai: Ai = Ai(),
    val webauthn: WebAuthn = WebAuthn(),
    val sessionTtl: Duration = Duration.ofHours(12),
    val otpPepper: String = "dev-pepper-change-me",
    val kafka: KafkaTopics = KafkaTopics(),
) {
    data class Password(
        val memoryKib: Int = 16384,
        val iterations: Int = 2,
        val parallelism: Int = 1,
        val saltBytes: Int = 16,
        val hashBytes: Int = 32,
    )

    data class Delay(
        val baseMs: Long = 150,
        val capMs: Long = 2000,
    )

    data class RateLimit(
        val window: Duration = Duration.ofMinutes(15),
        val ipLimit: Int = 40,
        val pairFailureLimit: Int = 8,
        val accountFailureCeiling: Int = 200,
        val accountSoftFailures: Int = 12,
        val registerIpLimit: Int = 10,
    )

    data class Stuffing(
        val distinctUsernames: Int = 8,
        val failureRatio: Double = 0.85,
        val minAttemptsForRatio: Int = 12,
        val distinctIps: Int = 6,
    )

    data class Risk(
        val stepUpAt: Int = 30,
        val strongAt: Int = 60,
        val impossibleTravelKmh: Int = 900,
    )

    data class StepUp(
        val otpTtl: Duration = Duration.ofMinutes(10),
        val freshWindow: Duration = Duration.ofMinutes(10),
        val maxAttempts: Int = 5,
        val requirePasskeyWhenEnrolled: Boolean = false,
        val fatigueMax: Int = 8,
        val fatigueWindow: Duration = Duration.ofMinutes(15),
    )

    data class Payout(
        val coolingOff: Duration = Duration.ofHours(24),
    )

    data class Account(
        val emailCoolingOff: Duration = Duration.ofHours(48),
        val revertWindow: Duration = Duration.ofDays(7),
    )

    data class Cookies(
        val secure: Boolean = false,
    )

    data class Alerts(
        val securityMailbox: String = "security@localhost",
    )

    data class ServiceAccounts(
        val tokenTtl: Duration = Duration.ofMinutes(15),
        val signatureSkew: Duration = Duration.ofMinutes(5),
        val velocityLimit: Int = 40,
        val keys: List<ServiceKey> = emptyList(),
    )

    data class ServiceKey(
        val name: String = "",
        val secret: String = "",
        val scopes: String = "",
        val allowedCidrs: String = "",
    )

    data class Market(
        val listingBurstThreshold: Int = 10,
        val listingBurstWindow: Duration = Duration.ofMinutes(15),
        val maxPriceDropRatio: Double = 0.5,
        val vehicleFloorCents: Int = 500_000,
    )

    data class Hibp(
        val mode: String = "offline",
        val remoteBaseUrl: String = "https://api.pwnedpasswords.com",
    )

    data class Ai(
        val mode: String = "auto",
        val baseUrl: String = "",
        val apiKey: String = "",
        val model: String = "chat-model",
    )

    data class WebAuthn(
        val rpId: String = "localhost",
        val rpName: String = "ato-shield",
        val origin: String = "http://localhost:18088",
    )

    data class KafkaTopics(
        val loginTopic: String = "ato.login.events",
        val riskTopic: String = "ato.risk.events",
    )
}
