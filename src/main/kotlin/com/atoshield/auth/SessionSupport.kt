package com.atoshield.auth

import com.atoshield.common.ApiError
import com.atoshield.common.Hashes
import com.atoshield.common.Tokens
import com.atoshield.config.AtoProperties
import com.atoshield.domain.AuthSession
import com.atoshield.domain.AuthSessionRepository
import com.atoshield.domain.SessionStatus
import com.atoshield.domain.TrustedDevice
import com.atoshield.domain.TrustedDeviceRepository
import com.atoshield.domain.UserAccount
import com.atoshield.domain.UserAccountRepository
import com.atoshield.internal.ServiceAccountService
import com.atoshield.policy.StubGeoIp
import com.fasterxml.jackson.databind.ObjectMapper
import jakarta.servlet.FilterChain
import jakarta.servlet.http.HttpServletRequest
import jakarta.servlet.http.HttpServletResponse
import org.springframework.http.HttpHeaders
import org.springframework.http.MediaType
import org.springframework.http.ResponseCookie
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken
import org.springframework.security.core.authority.SimpleGrantedAuthority
import org.springframework.security.core.context.SecurityContextHolder
import org.springframework.stereotype.Service
import org.springframework.web.filter.OncePerRequestFilter
import java.security.MessageDigest
import java.time.Clock
import java.time.Instant
import java.util.UUID

data class DealerPrincipal(
    val sessionId: UUID,
    val userId: UUID,
    val status: String,
)

@Service
class SessionAuthenticator(
    private val sessions: AuthSessionRepository,
    private val clock: Clock,
) {
    fun authenticate(rawToken: String): DealerPrincipal? {
        val session = sessions.findByTokenHash(Hashes.sha256(rawToken)) ?: return null
        if (session.revokedAt != null) return null
        if (!session.expiresAt.isAfter(clock.instant())) return null
        return DealerPrincipal(session.id, session.userId, session.status)
    }
}

class SessionAuthFilter(
    private val authenticator: SessionAuthenticator,
    private val sessions: AuthSessionRepository,
    private val serviceAccounts: ServiceAccountService,
    private val objectMapper: ObjectMapper,
) : OncePerRequestFilter() {
    override fun doFilterInternal(request: HttpServletRequest, response: HttpServletResponse, chain: FilterChain) {
        val header = request.getHeader("Authorization")
        val bearer = header?.takeIf { it.startsWith("Bearer ") }?.removePrefix("Bearer ")?.trim()
        if (bearer != null && bearer.startsWith("sat_")) {
            val service = serviceAccounts.authenticate(bearer)
            if (service != null) {
                SecurityContextHolder.getContext().authentication = UsernamePasswordAuthenticationToken(
                    service,
                    null,
                    listOf(SimpleGrantedAuthority("ROLE_SERVICE")),
                )
            }
            chain.doFilter(request, response)
            return
        }
        val cookie = request.cookies?.firstOrNull { it.name == "ato_session" }?.value
        val raw = bearer ?: cookie
        var principal: DealerPrincipal? = null
        if (!raw.isNullOrBlank()) {
            principal = authenticator.authenticate(raw)
            if (principal != null) {
                val role = if (principal.status == SessionStatus.ACTIVE) "ROLE_DEALER" else "ROLE_PENDING"
                SecurityContextHolder.getContext().authentication = UsernamePasswordAuthenticationToken(
                    principal,
                    null,
                    listOf(SimpleGrantedAuthority(role)),
                )
            }
        }
        if (cookie != null && principal != null && request.method !in SAFE_METHODS && !csrfOk(request, principal)) {
            response.status = 403
            response.contentType = MediaType.APPLICATION_JSON_VALUE
            response.characterEncoding = "UTF-8"
            objectMapper.writeValue(response.writer, ApiError("CSRF_REQUIRED", "This cookie session needs an X-CSRF-Token header."))
            return
        }
        chain.doFilter(request, response)
    }

    private fun csrfOk(request: HttpServletRequest, principal: DealerPrincipal): Boolean {
        val presented = request.getHeader("X-CSRF-Token") ?: return false
        val session = sessions.findById(principal.sessionId).orElse(null) ?: return false
        val actual = Hashes.sha256(presented)
        return MessageDigest.isEqual(actual.toByteArray(), session.csrfTokenHash.toByteArray())
    }

    companion object {
        private val SAFE_METHODS = setOf("GET", "HEAD", "OPTIONS", "TRACE")
    }
}

object SessionCookies {
    fun write(response: HttpServletResponse, name: String, value: String, httpOnly: Boolean, secure: Boolean, maxAgeSeconds: Long) {
        val cookie = ResponseCookie.from(name, value)
            .httpOnly(httpOnly)
            .secure(secure)
            .path("/")
            .maxAge(maxAgeSeconds)
            .sameSite("Strict")
            .build()
        response.addHeader(HttpHeaders.SET_COOKIE, cookie.toString())
    }
}

@Service
class SessionActivation(
    private val users: UserAccountRepository,
    private val devices: TrustedDeviceRepository,
    private val geo: StubGeoIp,
    private val clock: Clock,
    private val properties: AtoProperties,
) {
    fun establish(session: AuthSession, user: UserAccount) {
        remember(session, user, steppedUp = false)
    }

    fun activate(session: AuthSession): String {
        val user = users.findById(session.userId).orElseThrow()
        remember(session, user, steppedUp = true)
        val raw = Tokens.random()
        session.tokenHash = Hashes.sha256(raw)
        return raw
    }

    private fun remember(session: AuthSession, user: UserAccount, steppedUp: Boolean) {
        val now = clock.instant()
        val place = geo.lookup(session.ip)
        session.status = SessionStatus.ACTIVE
        if (steppedUp) {
            session.stepUpUntil = now.plus(properties.stepUp.freshWindow)
        }
        user.lastAuthAt = now
        user.lastAuthIp = session.ip
        user.lastAuthCountry = place.country
        user.lastAuthLat = place.latitude
        user.lastAuthLon = place.longitude
        val existing = devices.findByUserIdAndFingerprint(user.id, session.deviceFingerprint)
        if (existing == null) {
            devices.save(
                TrustedDevice(
                    userId = user.id,
                    fingerprint = session.deviceFingerprint,
                    firstIp = session.ip,
                    firstCountry = place.country,
                    firstSeenAt = now,
                    lastSeenAt = now,
                ),
            )
        } else {
            existing.lastSeenAt = now
        }
    }
}

fun freshUntil(session: AuthSession, now: Instant): Boolean =
    session.stepUpUntil?.isAfter(now) == true
