package com.atoshield.audit

import com.atoshield.common.Hashes
import java.time.Instant

data class AuditRow(
    val seq: Long,
    val prevHash: String,
    val hash: String,
    val occurredAt: Instant,
    val actorId: String,
    val action: String,
    val resourceType: String,
    val resourceId: String,
    val payload: String,
)

data class ChainVerification(
    val valid: Boolean,
    val records: Int,
    val headHash: String?,
    val brokenAt: Long?,
)

object AuditChain {
    const val GENESIS: String = "0000000000000000000000000000000000000000000000000000000000000000"

    fun canonical(
        seq: Long,
        prevHash: String,
        occurredAtEpochMilli: Long,
        actorId: String,
        action: String,
        resourceType: String,
        resourceId: String,
        payload: String,
    ): String = listOf(
        seq.toString(),
        prevHash,
        occurredAtEpochMilli.toString(),
        actorId,
        action,
        resourceType,
        resourceId,
        payload,
    ).joinToString("|")

    fun hash(
        seq: Long,
        prevHash: String,
        occurredAt: Instant,
        actorId: String,
        action: String,
        resourceType: String,
        resourceId: String,
        payload: String,
    ): String = Hashes.sha256(
        canonical(seq, prevHash, occurredAt.toEpochMilli(), actorId, action, resourceType, resourceId, payload),
    )

    fun verify(rows: List<AuditRow>): ChainVerification {
        if (rows.isEmpty()) return ChainVerification(true, 0, null, null)
        var previous = GENESIS
        rows.forEachIndexed { index, row ->
            val expectedSeq = index.toLong() + 1
            if (row.seq != expectedSeq || row.prevHash != previous) {
                return ChainVerification(false, rows.size, rows.last().hash, row.seq)
            }
            val recomputed = hash(
                row.seq,
                row.prevHash,
                row.occurredAt,
                row.actorId,
                row.action,
                row.resourceType,
                row.resourceId,
                row.payload,
            )
            if (recomputed != row.hash) {
                return ChainVerification(false, rows.size, rows.last().hash, row.seq)
            }
            previous = row.hash
        }
        return ChainVerification(true, rows.size, rows.last().hash, null)
    }
}
