package com.atoshield.hibp

import com.atoshield.common.Hashes
import com.atoshield.config.AtoProperties
import com.atoshield.metrics.SecurityMetrics
import org.slf4j.LoggerFactory
import org.springframework.http.client.JdkClientHttpRequestFactory
import org.springframework.stereotype.Component
import org.springframework.web.client.RestClient
import java.net.http.HttpClient
import java.time.Duration

data class PwnedCheck(
    val pwned: Boolean,
    val source: String,
    val count: Int,
    val unavailable: Boolean = false,
)

object HibpRangeParser {
    fun matchCount(body: String, suffix: String): Int {
        val target = suffix.uppercase()
        for (line in body.lineSequence()) {
            val trimmed = line.trim()
            if (trimmed.isEmpty()) continue
            val parts = trimmed.split(":")
            if (parts.size != 2) continue
            if (parts[0].equals(target, ignoreCase = true)) {
                return parts[1].trim().toIntOrNull() ?: 0
            }
        }
        return 0
    }
}

@Component
class OfflinePwnedPasswordChecker {
    private val passwords = listOf(
        "password",
        "123456",
        "123456789",
        "qwerty",
        "password123",
        "letmein",
        "admin",
        "welcome",
        "iloveyou",
        "dealer123",
        "111111",
        "abc123",
        "qwertyuiop12",
    )

    fun check(password: String): PwnedCheck {
        val hash = Hashes.sha1Upper(password)
        val prefix = hash.take(5)
        val suffix = hash.substring(5)
        val body = buildString {
            passwords.forEach { known ->
                val knownHash = Hashes.sha1Upper(known)
                if (knownHash.startsWith(prefix)) {
                    append(knownHash.substring(5))
                    append(":1\n")
                }
            }
            append("00000000000000000000000000000000000:0\n")
            append("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF:0\n")
        }
        val count = HibpRangeParser.matchCount(body, suffix)
        return PwnedCheck(pwned = count > 0, source = "offline", count = count)
    }
}

class RemoteHibpClient(private val restClient: RestClient) {
    fun check(password: String): PwnedCheck {
        val hash = Hashes.sha1Upper(password)
        val prefix = hash.take(5)
        val suffix = hash.substring(5)
        val body = restClient.get()
            .uri("/range/{prefix}", prefix)
            .header("Add-Padding", "true")
            .header("User-Agent", "ato-shield")
            .retrieve()
            .body(String::class.java)
            .orEmpty()
        val count = HibpRangeParser.matchCount(body, suffix)
        return PwnedCheck(pwned = count > 0, source = "remote", count = count)
    }
}

@Component
class PwnedPasswordService(
    private val properties: AtoProperties,
    private val offline: OfflinePwnedPasswordChecker,
    private val metrics: SecurityMetrics,
) {
    private val log = LoggerFactory.getLogger(javaClass)
    private val remote: RemoteHibpClient? = if (properties.hibp.mode.equals("remote", ignoreCase = true)) {
        val http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(3)).build()
        val factory = JdkClientHttpRequestFactory(http)
        factory.setReadTimeout(Duration.ofSeconds(4))
        RemoteHibpClient(RestClient.builder().baseUrl(properties.hibp.remoteBaseUrl).requestFactory(factory).build())
    } else {
        null
    }

    fun check(password: String): PwnedCheck {
        if (remote == null) {
            val result = offline.check(password)
            metrics.increment("ato.hibp.checked", "result", if (result.pwned) "pwned" else "clear", "source", "offline")
            return result
        }
        return try {
            val result = remote.check(password)
            metrics.increment("ato.hibp.checked", "result", if (result.pwned) "pwned" else "clear", "source", "remote")
            result
        } catch (ex: Exception) {
            log.warn("hibp remote check failed: {}", ex.javaClass.simpleName)
            val fallback = offline.check(password).copy(source = "fallback", unavailable = true)
            metrics.increment("ato.hibp.checked", "result", "fallback", "source", "fallback")
            fallback
        }
    }
}
