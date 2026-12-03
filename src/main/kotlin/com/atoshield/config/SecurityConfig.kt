package com.atoshield.config

import com.atoshield.auth.SessionAuthFilter
import com.atoshield.auth.SessionAuthenticator
import com.atoshield.common.ApiError
import com.atoshield.domain.AuthSessionRepository
import com.atoshield.internal.ServiceAccountService
import com.fasterxml.jackson.databind.ObjectMapper
import jakarta.servlet.http.HttpServletResponse
import org.springframework.context.annotation.Bean
import org.springframework.context.annotation.Configuration
import org.springframework.http.HttpMethod
import org.springframework.http.MediaType
import org.springframework.security.config.annotation.web.builders.HttpSecurity
import org.springframework.security.config.http.SessionCreationPolicy
import org.springframework.security.core.context.SecurityContextHolder
import org.springframework.security.web.SecurityFilterChain
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter

@Configuration
class SecurityConfig {
    @Bean
    fun sessionAuthFilter(
        authenticator: SessionAuthenticator,
        sessions: AuthSessionRepository,
        serviceAccounts: ServiceAccountService,
        objectMapper: ObjectMapper,
    ): SessionAuthFilter = SessionAuthFilter(authenticator, sessions, serviceAccounts, objectMapper)

    @Bean
    fun securityFilterChain(http: HttpSecurity, sessionAuthFilter: SessionAuthFilter, objectMapper: ObjectMapper): SecurityFilterChain {
        http
            .csrf { it.disable() }
            .sessionManagement { it.sessionCreationPolicy(SessionCreationPolicy.STATELESS) }
            .authorizeHttpRequests { auth ->
                auth.requestMatchers(HttpMethod.POST, "/api/v1/auth/register", "/api/v1/auth/login").permitAll()
                auth.requestMatchers(HttpMethod.POST, "/api/v1/auth/recovery", "/api/v1/auth/recovery/verify", "/api/v1/auth/recovery/complete").permitAll()
                auth.requestMatchers(HttpMethod.GET, "/api/v1/auth/not-me", "/api/v1/catalog", "/api/v1/account/revert").permitAll()
                auth.requestMatchers(HttpMethod.GET, "/listings/*").permitAll()
                auth.requestMatchers(HttpMethod.POST, "/api/v1/security/csp-report").permitAll()
                auth.requestMatchers(HttpMethod.POST, "/api/v1/internal/tokens").permitAll()
                auth.requestMatchers("/api/v1/internal/**").hasAuthority("ROLE_SERVICE")
                auth.requestMatchers("/actuator/health", "/actuator/health/**", "/actuator/info", "/actuator/prometheus").permitAll()
                auth.requestMatchers("/api/v1/step-up/**").hasAnyAuthority("ROLE_DEALER", "ROLE_PENDING")
                auth.requestMatchers(HttpMethod.POST, "/api/v1/auth/logout").hasAnyAuthority("ROLE_DEALER", "ROLE_PENDING")
                auth.requestMatchers(HttpMethod.POST, "/api/v1/sessions/*/revoke").hasAnyAuthority("ROLE_DEALER", "ROLE_PENDING")
                auth.requestMatchers(HttpMethod.POST, "/api/v1/sessions/owner-wins").hasAuthority("ROLE_DEALER")
                auth.requestMatchers("/api/v1/webauthn/register/**").hasAuthority("ROLE_DEALER")
                auth.requestMatchers("/api/v1/webauthn/assertion/**").hasAnyAuthority("ROLE_DEALER", "ROLE_PENDING")
                auth.requestMatchers("/api/v1/**").hasAuthority("ROLE_DEALER")
                auth.anyRequest().permitAll()
            }
            .exceptionHandling { handler ->
                handler.authenticationEntryPoint { _, response, _ ->
                    write(response, 401, ApiError("UNAUTHENTICATED", "Sign in required."), objectMapper)
                }
                handler.accessDeniedHandler { _, response, _ ->
                    val pending = SecurityContextHolder.getContext().authentication?.authorities
                        ?.any { it.authority == "ROLE_PENDING" } == true
                    val error = if (pending) {
                        ApiError("STEP_UP_REQUIRED", "Finish step-up before using the dealer session.")
                    } else {
                        ApiError("FORBIDDEN", "Not allowed.")
                    }
                    write(response, 403, error, objectMapper)
                }
            }
            .addFilterBefore(sessionAuthFilter, UsernamePasswordAuthenticationFilter::class.java)
        return http.build()
    }

    private fun write(response: HttpServletResponse, status: Int, error: ApiError, objectMapper: ObjectMapper) {
        response.status = status
        response.contentType = MediaType.APPLICATION_JSON_VALUE
        response.characterEncoding = "UTF-8"
        objectMapper.writeValue(response.writer, error)
    }
}
