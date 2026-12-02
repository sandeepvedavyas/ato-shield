package com.atoshield.policy

import java.time.Duration
import java.time.Instant
import kotlin.math.asin
import kotlin.math.cos
import kotlin.math.min
import kotlin.math.pow
import kotlin.math.sin
import kotlin.math.sqrt

object PasswordPolicy {
    fun violation(password: String, email: String): String? {
        if (password.length < 12) return "Use at least 12 characters."
        if (password.length > 200) return "Password is too long."
        if (!password.any { it.isLetter() } || !password.any { it.isDigit() }) return "Use both letters and digits."
        if (password.equals(email, ignoreCase = true)) return "Password must not match the email."
        return null
    }
}

object ProgressiveDelay {
    /**
     * Delay grows with failures of this IP+account pair only.
     * A flood against the account from somewhere else does not slow the dealer's own IP.
     * priorFailures is the number of earlier failures for the pair. The first attempt waits 0ms.
     */
    fun millis(priorPairFailures: Int, baseMs: Long, capMs: Long): Long {
        if (priorPairFailures <= 0 || baseMs <= 0 || capMs <= 0) return 0
        val exponent = (priorPairFailures - 1).coerceAtMost(5)
        val scaled = baseMs shl exponent
        return min(capMs, scaled)
    }
}

object RateLimitPolicy {
    fun blockCode(
        ipHits: Long,
        priorPairFailures: Int,
        accountFailures: Int,
        ipLimit: Int,
        pairLimit: Int,
        accountCeiling: Int,
    ): String? = when {
        ipHits > ipLimit -> "RATE_LIMIT_IP"
        priorPairFailures >= pairLimit -> "RATE_LIMIT_PAIR"
        accountFailures >= accountCeiling -> "RATE_LIMIT_ACCOUNT"
        else -> null
    }
}

data class StuffingSnapshot(
    val distinctUsernames: Int,
    val ipFailures: Int,
    val ipSuccesses: Int,
    val distinctIpsOnAccount: Int,
)

data class StuffingVerdict(
    val blockIp: Boolean,
    val forceStepUp: Boolean,
    val reasons: List<String>,
)

object StuffingHeuristics {
    fun evaluate(
        snapshot: StuffingSnapshot,
        distinctUsernameThreshold: Int,
        failureRatioThreshold: Double,
        minAttemptsForRatio: Int,
        distinctIpThreshold: Int,
    ): StuffingVerdict {
        val reasons = mutableListOf<String>()
        if (snapshot.distinctUsernames >= distinctUsernameThreshold) {
            reasons += "MANY_USERNAMES_PER_IP"
        }
        val attempts = snapshot.ipFailures + snapshot.ipSuccesses
        if (attempts >= minAttemptsForRatio && attempts > 0) {
            val ratio = snapshot.ipFailures.toDouble() / attempts.toDouble()
            if (ratio >= failureRatioThreshold) {
                reasons += "HIGH_FAILURE_RATIO"
            }
        }
        val forceStepUp = snapshot.distinctIpsOnAccount >= distinctIpThreshold
        if (forceStepUp) {
            reasons += "MANY_IPS_ON_ACCOUNT"
        }
        val blockReasons = reasons.filter { it != "MANY_IPS_ON_ACCOUNT" }
        return StuffingVerdict(blockIp = blockReasons.isNotEmpty(), forceStepUp = forceStepUp, reasons = reasons)
    }
}

data class GeoPlace(
    val country: String,
    val city: String,
    val latitude: Double,
    val longitude: Double,
    val known: Boolean,
)

object GeoMath {
    fun kilometers(lat1: Double, lon1: Double, lat2: Double, lon2: Double): Double {
        val earth = 6371.0
        val dLat = Math.toRadians(lat2 - lat1)
        val dLon = Math.toRadians(lon2 - lon1)
        val a = sin(dLat / 2).pow(2) +
            cos(Math.toRadians(lat1)) * cos(Math.toRadians(lat2)) * sin(dLon / 2).pow(2)
        return 2 * earth * asin(sqrt(a))
    }
}

class StubGeoIp {
    fun lookup(ip: String): GeoPlace = when {
        ip.startsWith("203.0.113.") -> GeoPlace("XX", "Home City", 15.25, 15.25, true)
        ip.startsWith("198.51.100.") -> GeoPlace("YY", "Remote Region", -55.75, -140.25, true)
        ip.startsWith("192.0.2.") -> GeoPlace("QQ", "Other Region", 45.5, -20.5, true)
        ip.startsWith("10.") || ip == "127.0.0.1" || ip == "::1" -> GeoPlace("XX", "Home City", 15.25, 15.25, true)
        else -> GeoPlace("ZZ", "Unknown", 0.0, 0.0, false)
    }
}

fun interface IpReputation {
    fun score(ip: String): Int
}

class StubIpReputation : IpReputation {
    override fun score(ip: String): Int = when {
        ip.startsWith("198.51.100.") -> 85
        ip.startsWith("192.0.2.") -> 45
        else -> 5
    }
}

data class RiskSignal(val code: String, val weight: Int)

data class RiskInput(
    val accountCountry: String,
    val currentCountry: String,
    val currentKnown: Boolean,
    val currentLat: Double,
    val currentLon: Double,
    val deviceKnown: Boolean,
    val hasAnyDevice: Boolean,
    val previousCountry: String?,
    val previousLat: Double?,
    val previousLon: Double?,
    val previousAt: Instant?,
    val now: Instant,
    val ipReputation: Int,
    val distributedIps: Boolean,
    val accountFailurePressure: Boolean,
    val subnetStuffing: Boolean,
    val pwnedPassword: Boolean,
    val recoveryRequired: Boolean,
)

data class RiskResult(
    val score: Int,
    val signals: List<RiskSignal>,
    val decision: String,
    val flagged: Boolean,
)

object RiskScorer {
    fun score(input: RiskInput, stepUpAt: Int, strongAt: Int, travelKmh: Int): RiskResult {
        val signals = mutableListOf<RiskSignal>()
        if (input.hasAnyDevice && !input.deviceKnown) {
            signals += RiskSignal("NEW_DEVICE", 30)
        }
        if (!input.currentCountry.equals(input.accountCountry, ignoreCase = true)) {
            signals += RiskSignal("NEW_COUNTRY", 35)
        }
        if (impossibleTravel(input, travelKmh)) {
            signals += RiskSignal("IMPOSSIBLE_TRAVEL", 40)
        }
        when {
            input.ipReputation >= 70 -> signals += RiskSignal("IP_REPUTATION_HIGH", 20)
            input.ipReputation >= 40 -> signals += RiskSignal("IP_REPUTATION_MED", 10)
        }
        if (input.distributedIps) signals += RiskSignal("DISTRIBUTED_IPS", 20)
        if (input.accountFailurePressure) signals += RiskSignal("ACCOUNT_FAILURE_PRESSURE", 15)
        if (input.subnetStuffing) signals += RiskSignal("SUBNET_STUFFING", 15)
        if (input.pwnedPassword) signals += RiskSignal("PWNED_PASSWORD", 30)
        if (input.recoveryRequired) signals += RiskSignal("RECOVERY_REQUIRED", 50)

        val total = signals.sumOf { it.weight }
        val codes = signals.map { it.code }.toSet()
        val flagged = total >= strongAt || "IMPOSSIBLE_TRAVEL" in codes || "RECOVERY_REQUIRED" in codes
        val decision = when {
            total >= strongAt || "IMPOSSIBLE_TRAVEL" in codes -> "STEP_UP_STRONG"
            total >= stepUpAt || "PWNED_PASSWORD" in codes || "RECOVERY_REQUIRED" in codes || "DISTRIBUTED_IPS" in codes -> "STEP_UP"
            else -> "ALLOW"
        }
        return RiskResult(total, signals, decision, flagged)
    }

    private fun impossibleTravel(input: RiskInput, travelKmh: Int): Boolean {
        if (!input.currentKnown) return false
        val prevLat = input.previousLat ?: return false
        val prevLon = input.previousLon ?: return false
        val prevAt = input.previousAt ?: return false
        if (input.previousCountry == "ZZ") return false
        val km = GeoMath.kilometers(prevLat, prevLon, input.currentLat, input.currentLon)
        if (km < 50) return false
        val hours = Duration.between(prevAt, input.now).toMillis() / 3_600_000.0
        if (hours <= 0.0) return true
        return km / hours > travelKmh
    }
}

object Iban {
    fun isValid(raw: String): Boolean {
        val compact = raw.replace(" ", "").uppercase()
        if (!compact.matches(Regex("^[A-Z]{2}[0-9]{2}[A-Z0-9]{10,30}$"))) return false
        val rearranged = compact.drop(4) + compact.take(4)
        val numeric = buildString {
            for (ch in rearranged) {
                if (ch.isDigit()) append(ch) else append(ch.code - 55)
            }
        }
        return numeric.toBigInteger().mod(97.toBigInteger()) == 1.toBigInteger()
    }
}

object PriceAnomalyPolicy {
    fun excessiveDrop(currentCents: Int, nextCents: Int, maxDropRatio: Double): Boolean {
        if (nextCents <= 0 || currentCents <= 0) return true
        val kept = nextCents.toDouble() / currentCents.toDouble()
        return kept < (1.0 - maxDropRatio)
    }
}

object StepUpMethods {
    fun available(passkeyEnrolled: Boolean, strong: Boolean, requirePasskeyWhenEnrolled: Boolean): List<String> {
        if (passkeyEnrolled && strong && requirePasskeyWhenEnrolled) return listOf("PASSKEY")
        if (passkeyEnrolled) return listOf("PASSKEY", "EMAIL_OTP")
        return listOf("EMAIL_OTP")
    }
}

object DescriptionDigest {
    fun normalize(description: String): String =
        description.lowercase().replace(Regex("\\s+"), " ").trim()
}
