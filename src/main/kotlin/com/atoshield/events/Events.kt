package com.atoshield.events

import com.atoshield.config.AtoProperties
import com.atoshield.metrics.SecurityMetrics
import com.fasterxml.jackson.databind.ObjectMapper
import org.apache.kafka.clients.consumer.ConsumerRecord
import org.slf4j.LoggerFactory
import org.springframework.kafka.annotation.KafkaListener
import org.springframework.kafka.core.KafkaTemplate
import org.springframework.stereotype.Component
import java.time.Instant
import java.util.UUID

data class LoginEvent(
    val eventId: UUID,
    val type: String,
    val occurredAt: Instant,
    val emailHash: String,
    val userId: UUID?,
    val ip: String,
    val country: String?,
    val success: Boolean,
    val reason: String,
    val riskScore: Int?,
    val decision: String?,
    val signals: List<String>,
)

data class RiskEvent(
    val eventId: UUID,
    val type: String,
    val occurredAt: Instant,
    val userId: UUID?,
    val source: String,
    val score: Int?,
    val reasons: List<String>,
    val detail: String,
)

@Component
class SecurityEventPublisher(
    private val kafka: KafkaTemplate<String, String>,
    private val objectMapper: ObjectMapper,
    private val properties: AtoProperties,
    private val metrics: SecurityMetrics,
) {
    private val log = LoggerFactory.getLogger(javaClass)

    fun login(event: LoginEvent) = send(properties.kafka.loginTopic, event.emailHash, event)

    fun risk(event: RiskEvent) = send(properties.kafka.riskTopic, event.userId?.toString() ?: event.eventId.toString(), event)

    private fun send(topic: String, key: String, payload: Any) {
        val json = objectMapper.writeValueAsString(payload)
        try {
            kafka.send(topic, key, json).whenComplete { _, error ->
                if (error != null) {
                    metrics.increment("ato.kafka.publish", "result", "failure")
                    log.warn("kafka publish failed topic={} error={}", topic, error.javaClass.simpleName)
                } else {
                    metrics.increment("ato.kafka.publish", "result", "success")
                }
            }
        } catch (ex: Exception) {
            metrics.increment("ato.kafka.publish", "result", "failure")
            log.warn("kafka publish failed topic={} error={}", topic, ex.javaClass.simpleName)
        }
    }
}

@Component
class SecurityEventListener(private val metrics: SecurityMetrics) {
    private val log = LoggerFactory.getLogger(javaClass)

    @KafkaListener(topics = ["\${ato.kafka.login-topic}", "\${ato.kafka.risk-topic}"], groupId = "ato-shield")
    fun onEvent(record: ConsumerRecord<String, String>) {
        metrics.increment("ato.events.consumed", "topic", record.topic())
        log.info("consumed security event topic={} bytes={}", record.topic(), record.value().length)
    }
}
