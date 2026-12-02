package com.atoshield.auth

import com.atoshield.config.AtoProperties
import org.springframework.security.crypto.argon2.Argon2PasswordEncoder
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder
import org.springframework.security.crypto.password.DelegatingPasswordEncoder
import org.springframework.security.crypto.password.PasswordEncoder
import org.springframework.stereotype.Component

@Component
class PasswordService(properties: AtoProperties) {
    private val encoder: PasswordEncoder = DelegatingPasswordEncoder(
        "argon2",
        mapOf(
            "argon2" to argon2(properties),
            "bcrypt" to BCryptPasswordEncoder(),
        ),
    )

    private val dummyHash: String = encoder.encode("dummy-password-not-a-secret")

    fun hash(raw: String): String = encoder.encode(raw)

    fun matches(raw: String, hash: String?): Boolean {
        val result = encoder.matches(raw, hash ?: dummyHash)
        return hash != null && result
    }

    private fun argon2(properties: AtoProperties): Argon2PasswordEncoder = Argon2PasswordEncoder(
        properties.password.saltBytes,
        properties.password.hashBytes,
        properties.password.parallelism,
        properties.password.memoryKib,
        properties.password.iterations,
    )
}
