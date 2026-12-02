package com.atoshield.auth

import com.atoshield.common.Hashes
import com.atoshield.config.AtoProperties
import com.atoshield.domain.AuthSession
import com.atoshield.domain.AuthSessionRepository
import com.atoshield.domain.SessionStatus
import com.atoshield.domain.TrustedDevice
import com.atoshield.domain.TrustedDeviceRepository
import com.atoshield.domain.UserAccount
import com.atoshield.domain.UserAccountRepository
import com.atoshield.policy.StubGeoIp
import jakarta.servlet.FilterChain
import jakarta.servlet.http.HttpServletRequest
import jakarta.servlet.http.HttpServletResponse
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken
import org.springframework.security.core.authority.SimpleGrantedAuthority
import org.springframework.security.core.context.SecurityContextHolder
import org.springframework.stereotype.Service
import org.springframework.web.filter.OncePerRequestFilter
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
) : OncePerRequestFilter() {
    override fun doFilterInternal(request: HttpServletRequest, response: HttpServletResponse, chain: FilterChain) {
        val header = request.getHeader("Authorization")
        if (header != null && header.startsWith("Bearer ")) {
            val principal = authenticator.authenticate(header.removePrefix("Bearer ").trim())
            if (principal != null) {
                val role = if (principal.status == SessionStatus.ACTIVE) "ROLE_DEALER" else "ROLE_PENDING"
                val auth = UsernamePasswordAuthenticationToken(principal, null, listOf(SimpleGrantedAuthority(role)))
                SecurityContextHolder.getContext().authentication = auth
            }
        }
        chain.doFilter(request, response)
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

    fun activate(session: AuthSession) {
        val user = users.findById(session.userId).orElseThrow()
        remember(session, user, steppedUp = true)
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
