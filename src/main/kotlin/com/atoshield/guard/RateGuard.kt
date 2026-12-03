package com.atoshield.guard

import com.atoshield.common.Hashes
import com.atoshield.config.AtoProperties
import com.atoshield.metrics.SecurityMetrics
import com.atoshield.policy.RateLimitPolicy
import com.atoshield.policy.StuffingHeuristics
import com.atoshield.policy.StuffingSnapshot
import org.springframework.data.redis.core.StringRedisTemplate
import org.springframework.stereotype.Service
import java.time.Clock
import java.time.Duration

data class GuardSnapshot(
    val blockCode: String?,
    val priorPairFailures: Int,
    val accountFailures: Int,
    val forceStepUp: Boolean,
    val subnetFlagged: Boolean,
    val reasons: List<String>,
)

@Service
class RateGuard(
    private val redis: StringRedisTemplate,
    private val properties: AtoProperties,
    private val clock: Clock,
    private val metrics: SecurityMetrics,
) {
    fun beginLogin(ip: String, email: String): GuardSnapshot {
        val emailHash = Hashes.sha256(email)
        val ipHits = incr("rl:ip:$ip")
        val priorPair = getCount("rl:pair:$ip:$emailHash")
        val accountFailures = getCount("rl:acct:$emailHash")
        val limitCode = RateLimitPolicy.blockCode(
            ipHits = ipHits,
            priorPairFailures = priorPair,
            accountFailures = accountFailures,
            ipLimit = properties.rateLimit.ipLimit,
            pairLimit = properties.rateLimit.pairFailureLimit,
            accountCeiling = properties.rateLimit.accountFailureCeiling,
        )
        if (limitCode != null) {
            metrics.increment("ato.ratelimit.blocks", "scope", limitCode.removePrefix("RATE_LIMIT_").lowercase())
            return GuardSnapshot(limitCode, priorPair, accountFailures, false, subnetFlagged(ip), listOf(limitCode))
        }
        val distinctUsers = sadd("stuff:users:$ip", emailHash)
        val distinctIps = sadd("stuff:ips:$emailHash", ip)
        val verdict = StuffingHeuristics.evaluate(
            StuffingSnapshot(
                distinctUsernames = distinctUsers,
                ipFailures = getCount("rl:ipfail:$ip"),
                ipSuccesses = getCount("rl:ipsucc:$ip"),
                distinctIpsOnAccount = distinctIps,
            ),
            properties.stuffing.distinctUsernames,
            properties.stuffing.failureRatio,
            properties.stuffing.minAttemptsForRatio,
            properties.stuffing.distinctIps,
        )
        if (verdict.blockIp) {
            markSubnet(ip)
            verdict.reasons.filter { it != "MANY_IPS_ON_ACCOUNT" }.forEach { reason ->
                metrics.increment("ato.stuffing.detected", "heuristic", reason)
            }
            return GuardSnapshot(
                blockCode = "STUFFING_BLOCKED",
                priorPairFailures = priorPair,
                accountFailures = accountFailures,
                forceStepUp = verdict.forceStepUp,
                subnetFlagged = true,
                reasons = verdict.reasons,
            )
        }
        return GuardSnapshot(
            blockCode = null,
            priorPairFailures = priorPair,
            accountFailures = accountFailures,
            forceStepUp = verdict.forceStepUp,
            subnetFlagged = subnetFlagged(ip),
            reasons = verdict.reasons,
        )
    }

    fun recordFailure(ip: String, email: String) {
        val emailHash = Hashes.sha256(email)
        incr("rl:pair:$ip:$emailHash")
        incr("rl:acct:$emailHash")
        incr("rl:ipfail:$ip")
    }

    fun recordSuccess(ip: String) {
        incr("rl:ipsucc:$ip")
    }

    fun allowRegister(ip: String): Boolean {
        val hits = incr("rl:register:$ip")
        if (hits > properties.rateLimit.registerIpLimit) {
            metrics.increment("ato.ratelimit.blocks", "scope", "register")
            return false
        }
        return true
    }

    fun listingBurst(userId: String): Long = incr("burst:listings:$userId", properties.market.listingBurstWindow)

    fun hit(name: String, window: Duration = properties.rateLimit.window): Long = incr(name, window)

    private fun incr(key: String, window: Duration = properties.rateLimit.window): Long {
        val redisKey = keyed(key, window)
        val count = redis.opsForValue().increment(redisKey) ?: 1
        if (count == 1L) {
            redis.expire(redisKey, window.plusSeconds(30))
        }
        return count
    }

    private fun getCount(key: String): Int =
        redis.opsForValue().get(keyed(key, properties.rateLimit.window))?.toIntOrNull() ?: 0

    private fun sadd(key: String, member: String): Int {
        val redisKey = keyed(key, properties.rateLimit.window)
        redis.opsForSet().add(redisKey, member)
        redis.expire(redisKey, properties.rateLimit.window.plusSeconds(30))
        return redis.opsForSet().size(redisKey)?.toInt() ?: 0
    }

    private fun keyed(key: String, window: Duration): String {
        val windowId = clock.instant().epochSecond / window.seconds.coerceAtLeast(1)
        return "ato:$key:$windowId"
    }

    private fun subnetKey(ip: String): String? {
        val parts = ip.split(".")
        if (parts.size != 4) return null
        return "ato:stuff:subnet:${parts[0]}.${parts[1]}.${parts[2]}"
    }

    private fun markSubnet(ip: String) {
        val key = subnetKey(ip) ?: return
        redis.opsForValue().set(key, "1", properties.rateLimit.window)
    }

    private fun subnetFlagged(ip: String): Boolean {
        val key = subnetKey(ip) ?: return false
        return redis.hasKey(key)
    }
}
