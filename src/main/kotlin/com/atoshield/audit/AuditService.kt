package com.atoshield.audit

import com.atoshield.domain.AuditRecord
import com.atoshield.domain.AuditRecordRepository
import com.atoshield.metrics.SecurityMetrics
import com.fasterxml.jackson.databind.ObjectMapper
import com.fasterxml.jackson.databind.SerializationFeature
import jakarta.persistence.EntityManager
import org.springframework.stereotype.Service
import org.springframework.transaction.annotation.Transactional
import java.time.Clock
import java.util.UUID

@Service
class AuditService(
    private val entityManager: EntityManager,
    private val records: AuditRecordRepository,
    private val objectMapper: ObjectMapper,
    private val clock: Clock,
    private val metrics: SecurityMetrics,
) {
    private val writer = objectMapper.copy().enable(SerializationFeature.ORDER_MAP_ENTRIES_BY_KEYS)

    @Transactional
    fun append(
        actorId: UUID?,
        action: String,
        resourceType: String,
        resourceId: String?,
        payload: Map<String, Any?>,
    ): AuditRecord {
        val locked = entityManager.createNativeQuery("SELECT last_seq FROM chain_head WHERE id = 1 FOR UPDATE")
            .singleResult
        val seq = (locked as Number).toLong() + 1
        val prev = if (seq == 1L) {
            AuditChain.GENESIS
        } else {
            records.findById(seq - 1).orElseThrow().hash
        }
        val occurredAt = clock.instant()
        val payloadJson = writer.writeValueAsString(payload).take(4000)
        val hash = AuditChain.hash(
            seq = seq,
            prevHash = prev,
            occurredAt = occurredAt,
            actorId = actorId?.toString().orEmpty(),
            action = action,
            resourceType = resourceType,
            resourceId = resourceId.orEmpty(),
            payload = payloadJson,
        )
        val saved = records.save(
            AuditRecord(
                seq = seq,
                prevHash = prev,
                hash = hash,
                occurredAt = occurredAt,
                actorId = actorId,
                action = action,
                resourceType = resourceType,
                resourceId = resourceId,
                payload = payloadJson,
            ),
        )
        entityManager.createNativeQuery("UPDATE chain_head SET last_seq = :seq WHERE id = 1")
            .setParameter("seq", seq)
            .executeUpdate()
        entityManager.flush()
        metrics.increment("ato.audit.appended")
        return saved
    }

    fun verify(): ChainVerification {
        val rows = records.findAllByOrderBySeqAsc().map {
            AuditRow(
                seq = it.seq,
                prevHash = it.prevHash,
                hash = it.hash,
                occurredAt = it.occurredAt,
                actorId = it.actorId?.toString().orEmpty(),
                action = it.action,
                resourceType = it.resourceType,
                resourceId = it.resourceId.orEmpty(),
                payload = it.payload,
            )
        }
        return AuditChain.verify(rows)
    }
}
