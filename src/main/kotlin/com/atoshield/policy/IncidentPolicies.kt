package com.atoshield.policy

object XssSignals {
    private val pattern = Regex(
        "(?i)(<\\s*/?\\s*script\\b|javascript\\s*:|on(?:error|load|click|mouseover|focus)\\s*=|<\\s*iframe\\b|<\\s*svg\\b|<\\s*embed\\b|<\\s*object\\b|data\\s*:\\s*text/html)",
    )

    fun hit(text: String): Boolean = pattern.containsMatchIn(text)
}

object HtmlSanitizer {
    private val allowed = setOf("p", "br", "strong", "em", "b", "i", "ul", "ol", "li")
    private val scriptOrStyle = Regex("(?is)<(script|style)[^>]*>.*?</\\1>")
    private val dangerousTag = Regex("(?is)</?(script|style|iframe|object|embed|svg|img|link|meta|base|form)[^>]*>")
    private val handler = Regex("(?i)\\son\\w+\\s*=\\s*(\"[^\"]*\"|'[^']*'|[^\\s>]+)")
    private val javascriptUrl = Regex("(?i)javascript\\s*:")
    private val dataHtml = Regex("(?i)data\\s*:\\s*text/html")
    private val tag = Regex("(?i)</?([a-z0-9]+)(\\s[^>]*)?>")

    fun sanitize(input: String): String {
        var text = scriptOrStyle.replace(input, "")
        text = dangerousTag.replace(text, "")
        text = handler.replace(text, "")
        text = javascriptUrl.replace(text, "")
        text = dataHtml.replace(text, "")
        text = tag.replace(text) { match ->
            val name = match.groupValues[1].lowercase()
            if (name !in allowed) {
                ""
            } else if (match.value.startsWith("</")) {
                "</$name>"
            } else if (name == "br") {
                "<br>"
            } else {
                "<$name>"
            }
        }
        return text.trim()
    }
}

object HtmlText {
    fun encode(value: String): String = buildString {
        value.forEach { ch ->
            when (ch) {
                '&' -> append("&amp;")
                '<' -> append("&lt;")
                '>' -> append("&gt;")
                '"' -> append("&quot;")
                '\'' -> append("&#39;")
                else -> append(ch)
            }
        }
    }
}

object CidrList {
    fun rules(csv: String): List<String> = csv.split(",").map { it.trim() }.filter { it.isNotEmpty() }

    fun isBound(csv: String): Boolean = rules(csv).isNotEmpty()

    fun allows(ip: String, csv: String): Boolean {
        val list = rules(csv)
        if (list.isEmpty()) return true
        return list.any { matches(ip, it) }
    }

    fun matches(ip: String, cidr: String): Boolean {
        val parts = cidr.split("/")
        if (parts.size != 2) return ip == cidr
        val prefix = parts[1].toIntOrNull() ?: return false
        if (prefix !in 0..32) return false
        val ipInt = ipv4(ip) ?: return false
        val netInt = ipv4(parts[0]) ?: return false
        if (prefix == 0) return true
        val mask = -1 shl (32 - prefix)
        return (ipInt xor netInt) and mask == 0
    }

    private fun ipv4(value: String): Int? {
        val parts = value.split(".")
        if (parts.size != 4) return null
        var result = 0
        for (part in parts) {
            val octet = part.toIntOrNull() ?: return null
            if (octet !in 0..255) return null
            result = (result shl 8) or octet
        }
        return result
    }
}

object StubAsn {
    fun lookup(ip: String): String = when {
        ip.startsWith("203.0.113.") || ip.startsWith("10.") || ip.startsWith("127.") -> "AS64500"
        ip.startsWith("198.51.100.") -> "AS64501"
        ip.startsWith("192.0.2.") -> "AS64502"
        else -> "AS64599"
    }
}

data class KeyUseDecision(val code: String?, val revoke: Boolean)

object KeyUsePolicy {
    fun evaluate(
        bound: Boolean,
        ipAllowed: Boolean,
        revoked: Boolean,
        expired: Boolean,
        countryChanged: Boolean,
        asnChanged: Boolean,
        usesInWindow: Int,
        velocityLimit: Int,
    ): KeyUseDecision = when {
        revoked -> KeyUseDecision("KEY_REVOKED", false)
        expired -> KeyUseDecision("KEY_EXPIRED", false)
        bound && !ipAllowed -> KeyUseDecision("KEY_IP_DENIED", false)
        countryChanged || asnChanged -> KeyUseDecision("KEY_ANOMALY", true)
        usesInWindow > velocityLimit -> KeyUseDecision("KEY_VELOCITY", true)
        else -> KeyUseDecision(null, false)
    }
}

object SecretPatterns {
    private val rules = listOf(
        "ato-live-service-key" to Regex("atos_live_[A-Za-z0-9_\\-]{20,}"),
        "pem-private-key" to Regex("-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
        "cloud-access-key" to Regex("AKIA[0-9A-Z]{16}"),
    )

    fun scan(text: String): List<String> = rules.filter { it.second.containsMatchIn(text) }.map { it.first }
}

object SessionRevocationPolicy {
    fun protectOwner(actorIsOwnerDevice: Boolean, targetIsOwnerDevice: Boolean): Boolean =
        !actorIsOwnerDevice && targetIsOwnerDevice
}
