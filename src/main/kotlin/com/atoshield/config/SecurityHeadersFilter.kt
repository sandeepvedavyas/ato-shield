package com.atoshield.config

import com.atoshield.common.Tokens
import jakarta.servlet.FilterChain
import jakarta.servlet.http.HttpServletRequest
import jakarta.servlet.http.HttpServletResponse
import org.springframework.core.Ordered
import org.springframework.core.annotation.Order
import org.springframework.stereotype.Component
import org.springframework.web.filter.OncePerRequestFilter

@Component
@Order(Ordered.HIGHEST_PRECEDENCE)
class SecurityHeadersFilter : OncePerRequestFilter() {
    override fun doFilterInternal(request: HttpServletRequest, response: HttpServletResponse, filterChain: FilterChain) {
        val nonce = Tokens.random(16)
        request.setAttribute(NONCE, nonce)
        response.setHeader(
            "Content-Security-Policy",
            "default-src 'none'; script-src 'nonce-$nonce'; style-src 'nonce-$nonce'; img-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; report-uri /api/v1/security/csp-report",
        )
        response.setHeader("X-Content-Type-Options", "nosniff")
        response.setHeader("Referrer-Policy", "no-referrer")
        response.setHeader("X-Frame-Options", "DENY")
        filterChain.doFilter(request, response)
    }

    companion object {
        const val NONCE = "cspNonce"
    }
}
