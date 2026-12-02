package com.atoshield

import com.atoshield.auth.PasswordService
import com.atoshield.config.AtoProperties
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder

class PasswordTests {
    @Test
    fun productionDefaultsStayOnArgon2idCost() {
        val defaults = AtoProperties()
        assertEquals(16384, defaults.password.memoryKib)
        assertEquals(2, defaults.password.iterations)
        assertEquals("offline", defaults.hibp.mode)
        assertFalse(defaults.trustClientIpHeader)
    }

    @Test
    fun argon2RoundTripAndBcryptStillVerifies() {
        val service = PasswordService(
            AtoProperties(password = AtoProperties.Password(memoryKib = 4096, iterations = 1, parallelism = 1)),
        )
        val hash = service.hash("Market-Stable-Horse-92")
        assertTrue(hash.startsWith("{argon2}"))
        assertTrue(service.matches("Market-Stable-Horse-92", hash))
        assertFalse(service.matches("wrong-password-1", hash))
        assertFalse(service.matches("Market-Stable-Horse-92", null))
        val bcrypt = BCryptPasswordEncoder().encode("correct-horse-1")
        assertTrue(service.matches("correct-horse-1", "{bcrypt}$bcrypt"))
    }
}
