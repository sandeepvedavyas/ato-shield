package com.atoshield

import com.atoshield.policy.CidrList
import com.atoshield.policy.HtmlSanitizer
import com.atoshield.policy.HtmlText
import com.atoshield.policy.KeyUsePolicy
import com.atoshield.policy.SecretPatterns
import com.atoshield.policy.SessionRevocationPolicy
import com.atoshield.policy.XssSignals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class IncidentPolicyTests {
    @Test
    fun xssSignalAndSanitizerKeepSafeText() {
        val payload = """<script>alert(1)</script><strong>dealer</strong><img src=x onerror=alert(1)>"""
        assertTrue(XssSignals.hit(payload))
        assertFalse(XssSignals.hit("Registered 2019 wagon, inspection current."))
        val clean = HtmlSanitizer.sanitize(payload)
        assertFalse(clean.contains("<script"))
        assertFalse(clean.contains("onerror"))
        assertTrue(clean.contains("<strong>dealer</strong>"))
        assertEquals("&lt;script&gt;", HtmlText.encode("<script>"))
    }

    @Test
    fun cidrAllowListIsPrefixBased() {
        assertTrue(CidrList.allows("203.0.113.10", "203.0.113.0/24,10.0.0.0/8"))
        assertTrue(CidrList.allows("10.9.2.4", "10.0.0.0/8"))
        assertFalse(CidrList.allows("198.51.100.77", "203.0.113.0/24"))
        assertFalse(CidrList.isBound(""))
        assertTrue(CidrList.allows("198.51.100.77", ""))
    }

    @Test
    fun keyUsePolicyRevokesOnNewCountryButNotOnIpMiss() {
        val denied = KeyUsePolicy.evaluate(true, false, false, false, false, false, 1, 40)
        assertEquals("KEY_IP_DENIED", denied.code)
        assertFalse(denied.revoke)
        val anomaly = KeyUsePolicy.evaluate(false, true, false, false, true, false, 1, 40)
        assertEquals("KEY_ANOMALY", anomaly.code)
        assertTrue(anomaly.revoke)
        val revoked = KeyUsePolicy.evaluate(false, true, true, false, true, false, 1, 40)
        assertEquals("KEY_REVOKED", revoked.code)
        val fast = KeyUsePolicy.evaluate(false, true, false, false, false, false, 41, 40)
        assertEquals("KEY_VELOCITY", fast.code)
        assertTrue(fast.revoke)
    }

    @Test
    fun secretPatternsIgnoreDemoKeys() {
        assertEquals(listOf("ato-live-service-key"), SecretPatterns.scan("atos_live_" + "a".repeat(24)))
        assertTrue(SecretPatterns.scan("atos_demo_bound_key_please_rotate").isEmpty())
        assertEquals(listOf("pem-private-key"), SecretPatterns.scan("-----BEGIN PRIVATE KEY-----\nabc"))
    }

    @Test
    fun unknownDeviceCannotRevokeOwnerSession() {
        assertTrue(SessionRevocationPolicy.protectOwner(actorIsOwnerDevice = false, targetIsOwnerDevice = true))
        assertFalse(SessionRevocationPolicy.protectOwner(actorIsOwnerDevice = true, targetIsOwnerDevice = true))
        assertFalse(SessionRevocationPolicy.protectOwner(actorIsOwnerDevice = false, targetIsOwnerDevice = false))
    }
}
