package com.atoshield.notify

import com.atoshield.common.Hashes
import com.atoshield.common.Tokens
import com.atoshield.config.AtoProperties
import com.atoshield.domain.RecoveryToken
import com.atoshield.domain.RecoveryTokenRepository
import com.atoshield.domain.UserAccount
import org.slf4j.LoggerFactory
import org.springframework.context.annotation.Profile
import org.springframework.mail.SimpleMailMessage
import org.springframework.mail.javamail.JavaMailSender
import org.springframework.stereotype.Component
import org.springframework.stereotype.Service
import java.time.Clock
import java.time.Duration
import java.util.UUID
import java.util.concurrent.CopyOnWriteArrayList

interface AlertSink {
    fun send(to: String, subject: String, body: String)
}

@Component
@Profile("!test")
class SmtpAlertSink(
    private val mail: JavaMailSender,
    private val properties: AtoProperties,
) : AlertSink {
    private val log = LoggerFactory.getLogger(javaClass)

    override fun send(to: String, subject: String, body: String) {
        try {
            val message = SimpleMailMessage()
            message.from = properties.mailFrom
            message.setTo(to)
            message.subject = subject
            message.text = body
            mail.send(message)
            log.info("sent mail subject={} recipientHash={}", subject, Hashes.sha256(to).take(12))
        } catch (ex: Exception) {
            log.warn("mail send failed subject={} error={}", subject, ex.javaClass.simpleName)
        }
    }
}

data class StoredMail(val to: String, val subject: String, val body: String)

@Component
@Profile("test")
class InMemoryAlertSink : AlertSink {
    val messages: MutableList<StoredMail> = CopyOnWriteArrayList()

    override fun send(to: String, subject: String, body: String) {
        messages += StoredMail(to, subject, body)
    }

    fun latest(to: String, subjectContains: String): StoredMail? =
        messages.lastOrNull { it.to.equals(to, ignoreCase = true) && it.subject.contains(subjectContains) }
}

@Service
class RecoveryLinks(
    private val tokens: RecoveryTokenRepository,
    private val properties: AtoProperties,
    private val clock: Clock,
) {
    fun issue(userId: UUID): String {
        val token = Tokens.random()
        tokens.save(
            RecoveryToken(
                userId = userId,
                tokenHash = Hashes.sha256(token),
                expiresAt = clock.instant().plus(Duration.ofHours(24)),
                createdAt = clock.instant(),
            ),
        )
        return "${properties.publicBaseUrl.trimEnd('/')}/api/v1/auth/not-me?token=$token"
    }
}

@Service
class NotificationService(
    private val sink: AlertSink,
    private val links: RecoveryLinks,
) {
    fun signInReview(user: UserAccount, country: String, ip: String, score: Int, decision: String) {
        val link = links.issue(user.id)
        sink.send(
            user.email,
            "ato-shield sign-in needs review",
            """
            A sign-in to ${user.displayName} needs review.
            Country: $country
            IP: $ip
            Risk score: $score
            Decision: $decision

            If this wasn't you, revoke every session:
            $link
            """.trimIndent(),
        )
    }

    fun otp(user: UserAccount, code: String, purpose: String) {
        val link = links.issue(user.id)
        sink.send(
            user.email,
            "ato-shield sign-in code",
            """
            Your ato-shield code for $purpose is below. It expires in 10 minutes.
            code: $code

            If this wasn't you, revoke every session:
            $link
            """.trimIndent(),
        )
    }

    fun sensitive(user: UserAccount, action: String, detail: String) {
        val link = links.issue(user.id)
        sink.send(
            user.email,
            "ato-shield sensitive action on your dealer account",
            """
            Sensitive action: $action
            $detail

            If this wasn't you, revoke every session:
            $link
            """.trimIndent(),
        )
    }

    fun sessionsRevoked(user: UserAccount, count: Int) {
        sink.send(
            user.email,
            "ato-shield sessions revoked",
            "Revoked $count session(s) after a 'this wasn't me' confirmation. The next sign-in will require a step-up.",
        )
    }

    fun mfaLocked(user: UserAccount) {
        val link = links.issue(user.id)
        sink.send(
            user.email,
            "ato-shield verification locked",
            """
            Repeated wrong codes locked a verification challenge on ${user.displayName}.
            If this wasn't you, revoke every session:
            $link
            """.trimIndent(),
        )
    }

    fun mfaFatigue(user: UserAccount, issued: Int) {
        val link = links.issue(user.id)
        sink.send(
            user.email,
            "ato-shield verification fatigue",
            """
            $issued verification codes were requested in a short window.
            Further codes are paused. If this wasn't you, revoke every session:
            $link
            """.trimIndent(),
        )
    }

    fun mfaChanged(user: UserAccount, detail: String) {
        val link = links.issue(user.id)
        sink.send(
            user.email,
            "ato-shield verification method changed",
            """
            $detail

            If this wasn't you, revoke every session:
            $link
            """.trimIndent(),
        )
    }

    fun logoutStorm(user: UserAccount, detail: String) {
        val link = links.issue(user.id)
        sink.send(
            user.email,
            "ato-shield session revocation",
            """
            $detail

            Sessions from the owner's own device were kept. Other sessions were locked.
            If you still see a session you do not recognize, revoke every session:
            $link
            """.trimIndent(),
        )
    }

    fun concurrentSession(user: UserAccount, country: String, ip: String) {
        val link = links.issue(user.id)
        sink.send(
            user.email,
            "ato-shield concurrent session",
            """
            A second device signed in while another session was still open.
            Country: $country
            IP: $ip

            If this wasn't you, revoke every session:
            $link
            """.trimIndent(),
        )
    }

    fun credentialChange(to: String, displayName: String, kind: String, detail: String, revertUrl: String) {
        sink.send(
            to,
            "ato-shield account change",
            """
            $displayName: $kind
            $detail

            This link reverts the change and is valid for a limited number of days:
            $revertUrl
            """.trimIndent(),
        )
    }

    fun supportRecovery(to: String, displayName: String, code: String, token: String) {
        sink.send(
            to,
            "ato-shield account recovery",
            """
            Account recovery for $displayName.
            support code: $code
            token: $token

            A recovery link alone cannot set a new password or turn off a passkey.
            """.trimIndent(),
        )
    }
}

@Service
class SecurityMailbox(
    private val properties: AtoProperties,
    private val sink: AlertSink,
) {
    fun send(subject: String, body: String) {
        sink.send(properties.alerts.securityMailbox, subject, body)
    }
}
