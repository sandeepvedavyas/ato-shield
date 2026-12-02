package com.atoshield.common

import jakarta.servlet.http.HttpServletRequest
import org.springframework.http.HttpStatus
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64

object Hashes {
    fun sha256(value: String): String = hex(MessageDigest.getInstance("SHA-256").digest(value.toByteArray(Charsets.UTF_8)))

    fun sha1Upper(value: String): String =
        hex(MessageDigest.getInstance("SHA-1").digest(value.toByteArray(Charsets.UTF_8))).uppercase()

    fun hmacSha256(pepper: String, value: String): ByteArray {
        val mac = javax.crypto.Mac.getInstance("HmacSHA256")
        mac.init(javax.crypto.spec.SecretKeySpec(pepper.toByteArray(Charsets.UTF_8), "HmacSHA256"))
        return mac.doFinal(value.toByteArray(Charsets.UTF_8))
    }

    fun hex(bytes: ByteArray): String = bytes.joinToString("") { "%02x".format(it) }

    fun constantTimeEquals(left: ByteArray, right: ByteArray): Boolean = MessageDigest.isEqual(left, right)
}

object Tokens {
    private val random = SecureRandom()

    fun random(bytes: Int = 32): String {
        val buffer = ByteArray(bytes)
        random.nextBytes(buffer)
        return Base64.getUrlEncoder().withoutPadding().encodeToString(buffer)
    }

    fun otpCode(): String = "%06d".format(random.nextInt(1_000_000))
}

fun normalizeEmail(email: String): String = email.trim().lowercase()

class ApiException(
    val status: HttpStatus,
    val code: String,
    message: String,
    val details: Map<String, Any?> = emptyMap(),
) : RuntimeException(message)

data class ApiError(
    val code: String,
    val message: String,
    val details: Map<String, Any?> = emptyMap(),
)

fun clientIp(request: HttpServletRequest, trustHeader: Boolean, headerName: String): String {
    if (trustHeader) {
        val raw = request.getHeader(headerName)
        if (!raw.isNullOrBlank()) {
            val candidate = raw.split(",")[0].trim()
            if (candidate.matches(Regex("^[0-9a-fA-F:.]+$")) && candidate.length <= 64) {
                return candidate
            }
        }
    }
    return request.remoteAddr ?: "0.0.0.0"
}

fun userAgent(request: HttpServletRequest): String =
    (request.getHeader("User-Agent") ?: "unknown").take(400)
