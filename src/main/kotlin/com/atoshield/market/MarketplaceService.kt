package com.atoshield.market

import com.atoshield.ai.ScamDetection
import com.atoshield.ai.ScamDetectionService
import com.atoshield.audit.AuditService
import com.atoshield.auth.DealerPrincipal
import com.atoshield.common.ApiException
import com.atoshield.common.Hashes
import com.atoshield.config.AtoProperties
import com.atoshield.domain.CspReport
import com.atoshield.domain.CspReportRepository
import com.atoshield.domain.Listing
import com.atoshield.domain.ListingRepository
import com.atoshield.domain.ListingStatus
import com.atoshield.domain.UserAccountRepository
import com.atoshield.events.RiskEvent
import com.atoshield.events.SecurityEventPublisher
import com.atoshield.guard.RateGuard
import com.atoshield.metrics.SecurityMetrics
import com.atoshield.notify.NotificationService
import com.atoshield.policy.DescriptionDigest
import com.atoshield.policy.HtmlSanitizer
import com.atoshield.policy.Iban
import com.atoshield.policy.PriceAnomalyPolicy
import com.atoshield.stepup.StepUpService
import org.springframework.http.HttpStatus
import org.springframework.scheduling.annotation.Scheduled
import org.springframework.stereotype.Service
import org.springframework.transaction.annotation.Transactional
import java.time.Clock
import java.time.Instant
import java.util.UUID

data class ListingView(
    val id: UUID,
    val title: String,
    val description: String,
    val priceCents: Int,
    val currency: String,
    val status: String,
    val scam: Boolean,
    val reasons: List<String>,
    val burstFlagged: Boolean,
)

data class CatalogItem(
    val id: UUID,
    val title: String,
    val priceCents: Int,
    val currency: String,
    val city: String,
)

data class PayoutView(
    val status: String,
    val currentIban: String?,
    val pendingIban: String?,
    val effectiveAt: Instant?,
)

data class PriceUpdate(val listingId: UUID, val priceCents: Int)

@Service
class MarketplaceService(
    private val users: UserAccountRepository,
    private val listings: ListingRepository,
    private val reports: CspReportRepository,
    private val scamDetection: ScamDetectionService,
    private val stepUp: StepUpService,
    private val rateGuard: RateGuard,
    private val audit: AuditService,
    private val events: SecurityEventPublisher,
    private val notifications: NotificationService,
    private val metrics: SecurityMetrics,
    private val properties: AtoProperties,
    private val clock: Clock,
) {
    @Transactional
    fun createListing(principal: DealerPrincipal, title: String, description: String, priceCents: Int, currency: String): ListingView {
        val user = users.findById(principal.userId).orElseThrow()
        val count = rateGuard.listingBurst(user.id.toString())
        val overBurst = count > properties.market.listingBurstThreshold
        val fresh = stepUp.isFresh(principal)
        if (overBurst && !fresh) {
            audit.append(user.id, "LISTING_BURST_BLOCKED", "user", user.id.toString(), mapOf("count" to count))
            events.risk(RiskEvent(UUID.randomUUID(), "risk.flagged", clock.instant(), user.id, "LISTING_BURST", null, listOf("LISTING_BURST"), "Listing create burst"))
            metrics.increment("ato.sensitive.blocked", "action", "LISTING_BURST")
            notifications.sensitive(user, "LISTING_BURST_BLOCKED", "A burst of new listings was blocked. Count in the window: $count.")
            throw ApiException(HttpStatus.FORBIDDEN, "LISTING_BURST", "Too many listings in a short window. Finish a step-up to continue.")
        }
        val normalized = DescriptionDigest.normalize(description)
        val digest = Hashes.sha256(normalized)
        val duplicate = normalized.length >= 40 && listings.countByDescriptionHash(digest) > 0
        val detection = scamDetection.detect(title, description, priceCents, duplicate)
        val status = if (detection.scam) ListingStatus.QUARANTINED else ListingStatus.PUBLISHED
        val storedTitle = HtmlSanitizer.sanitize(title).ifBlank { "listing" }
        val storedDescription = HtmlSanitizer.sanitize(description)
        val saved = listings.save(
            Listing(
                dealerId = user.id,
                title = storedTitle.take(160),
                description = storedDescription.take(4000),
                descriptionHash = digest,
                priceCents = priceCents,
                currency = currency.uppercase(),
                status = status,
                scamReasons = detection.reasons.joinToString(",").ifBlank { null },
                createdAt = clock.instant(),
            ),
        )
        val action = if (detection.scam) "LISTING_QUARANTINED" else "LISTING_CREATED"
        audit.append(
            user.id,
            action,
            "listing",
            saved.id.toString(),
            mapOf("status" to status, "reasons" to detection.reasons, "priceCents" to priceCents, "burst" to overBurst),
        )
        if (detection.scam) {
            detection.reasons.forEach { metrics.increment("ato.scam.flagged", "reason", it) }
            events.risk(
                RiskEvent(
                    UUID.randomUUID(),
                    "risk.flagged",
                    clock.instant(),
                    user.id,
                    "SCAM_LISTING",
                    null,
                    detection.reasons,
                    "Listing quarantined",
                ),
            )
            notifications.sensitive(user, "LISTING_QUARANTINED", "A listing was held back: ${detection.reasons.joinToString(", ")}.")
        }
        if (overBurst) {
            metrics.increment("ato.risk.flagged", "source", "listing_burst")
        }
        return toView(saved, detection, overBurst)
    }

    @Transactional
    fun changePrices(principal: DealerPrincipal, updates: List<PriceUpdate>) {
        stepUp.requireFresh(principal)
        val user = users.findById(principal.userId).orElseThrow()
        if (updates.isEmpty() || updates.size > 20) {
            throw ApiException(HttpStatus.BAD_REQUEST, "VALIDATION", "Send between 1 and 20 price updates.")
        }
        val owned = updates.map { update ->
            val listing = listings.findById(update.listingId).orElseThrow {
                ApiException(HttpStatus.NOT_FOUND, "NOT_FOUND", "Listing was not found.")
            }
            if (listing.dealerId != user.id) {
                throw ApiException(HttpStatus.NOT_FOUND, "NOT_FOUND", "Listing was not found.")
            }
            listing to update.priceCents
        }
        val anomalous = owned.filter { (listing, next) ->
            PriceAnomalyPolicy.excessiveDrop(listing.priceCents, next, properties.market.maxPriceDropRatio)
        }
        if (anomalous.isNotEmpty()) {
            audit.append(
                user.id,
                "PRICE_CHANGE_BLOCKED",
                "listing",
                anomalous.first().first.id.toString(),
                mapOf("count" to anomalous.size, "reason" to "PRICE_ANOMALY"),
            )
            events.risk(
                RiskEvent(
                    UUID.randomUUID(),
                    "risk.flagged",
                    clock.instant(),
                    user.id,
                    "PRICE_ANOMALY",
                    null,
                    listOf("PRICE_ANOMALY"),
                    "Bulk price drop blocked",
                ),
            )
            metrics.increment("ato.sensitive.blocked", "action", "PRICE_ANOMALY")
            metrics.increment("ato.risk.flagged", "source", "price")
            notifications.sensitive(user, "PRICE_ANOMALY", "A bulk price edit was blocked because prices dropped too far.")
            throw ApiException(
                HttpStatus.CONFLICT,
                "PRICE_ANOMALY",
                "Those prices drop too far and were not applied.",
                mapOf("flagged" to true, "blocked" to anomalous.size),
            )
        }
        owned.forEach { (listing, next) -> listing.priceCents = next }
        audit.append(user.id, "PRICES_UPDATED", "listing", user.id.toString(), mapOf("count" to owned.size))
    }

    @Transactional
    fun changeIban(principal: DealerPrincipal, iban: String): PayoutView {
        stepUp.requireFresh(principal)
        val user = users.findById(principal.userId).orElseThrow()
        val compact = iban.replace(" ", "").uppercase()
        if (!Iban.isValid(compact)) {
            throw ApiException(HttpStatus.BAD_REQUEST, "IBAN_INVALID", "That IBAN failed the checksum.")
        }
        val effectiveAt = clock.instant().plus(properties.payout.coolingOff)
        user.pendingIban = compact
        user.pendingIbanEffectiveAt = effectiveAt
        audit.append(
            user.id,
            "PAYOUT_CHANGE_HELD",
            "payout",
            user.id.toString(),
            mapOf("effectiveAt" to effectiveAt.toString(), "ibanLast4" to compact.takeLast(4)),
        )
        events.risk(
            RiskEvent(
                UUID.randomUUID(),
                "risk.flagged",
                clock.instant(),
                user.id,
                "PAYOUT_IBAN",
                null,
                listOf("PAYOUT_HELD"),
                "IBAN change held until $effectiveAt",
            ),
        )
        metrics.increment("ato.sensitive.held", "action", "PAYOUT_IBAN")
        notifications.sensitive(
            user,
            "PAYOUT_CHANGE_HELD",
            "A new payout IBAN ending ${compact.takeLast(4)} is on hold until $effectiveAt. It will not pay out before then.",
        )
        return payoutView(user)
    }

    fun payout(principal: DealerPrincipal): PayoutView {
        val user = users.findById(principal.userId).orElseThrow()
        return payoutView(user)
    }

    @Scheduled(fixedDelay = 60_000)
    @Transactional
    fun applyDue() {
        val due = users.findByPendingIbanIsNotNullAndPendingIbanEffectiveAtBefore(clock.instant())
        due.forEach { user ->
            val next = user.pendingIban ?: return@forEach
            user.payoutIban = next
            user.pendingIban = null
            user.pendingIbanEffectiveAt = null
            audit.append(user.id, "PAYOUT_CHANGE_APPLIED", "payout", user.id.toString(), mapOf("ibanLast4" to next.takeLast(4)))
            metrics.increment("ato.payout.applied")
            notifications.sensitive(user, "PAYOUT_CHANGE_APPLIED", "The held payout IBAN is now active.")
        }
    }

    fun myListings(principal: DealerPrincipal): List<ListingView> =
        listings.findByDealerIdOrderByCreatedAtDesc(principal.userId).map { listing ->
            ListingView(
                id = listing.id,
                title = listing.title,
                description = listing.description,
                priceCents = listing.priceCents,
                currency = listing.currency,
                status = listing.status,
                scam = listing.status == ListingStatus.QUARANTINED,
                reasons = listing.scamReasons?.split(",")?.filter { it.isNotBlank() } ?: emptyList(),
                burstFlagged = false,
            )
        }

    @Transactional
    fun recordCspReport(documentUri: String, violatedDirective: String, blockedUri: String?, sourceIp: String): Boolean {
        val listingId = UUID_IN_TEXT.find(documentUri)?.value?.let { runCatching { UUID.fromString(it) }.getOrNull() }
        reports.save(
            CspReport(
                listingId = listingId,
                documentUri = documentUri.take(500),
                violatedDirective = violatedDirective.take(200),
                blockedUri = blockedUri?.take(500),
                sourceIp = sourceIp.take(64),
                createdAt = clock.instant(),
            ),
        )
        metrics.increment("ato.csp.reports")
        val listing = listingId?.let { listings.findById(it).orElse(null) } ?: return false
        if (listing.status == ListingStatus.QUARANTINED) return true
        listing.status = ListingStatus.QUARANTINED
        val reasons = (listing.scamReasons?.split(",")?.filter { it.isNotBlank() } ?: emptyList()) + "CSP_VIOLATION"
        listing.scamReasons = reasons.distinct().joinToString(",").take(500)
        audit.append(
            listing.dealerId,
            "LISTING_QUARANTINED",
            "listing",
            listing.id.toString(),
            mapOf("reasons" to listOf("CSP_VIOLATION"), "source" to "csp-report"),
        )
        metrics.increment("ato.scam.flagged", "reason", "CSP_VIOLATION")
        val dealer = users.findById(listing.dealerId).orElse(null)
        if (dealer != null) {
            notifications.sensitive(dealer, "LISTING_QUARANTINED", "A browser content-security report quarantined a listing.")
        }
        return true
    }

    fun catalog(): List<CatalogItem> {
        val published = listings.findByStatus(ListingStatus.PUBLISHED)
        return published.map { listing ->
            val dealer = users.findById(listing.dealerId).orElse(null)
            CatalogItem(listing.id, listing.title, listing.priceCents, listing.currency, dealer?.city ?: "")
        }
    }

    private fun payoutView(user: com.atoshield.domain.UserAccount): PayoutView = PayoutView(
        status = if (user.pendingIban != null) "HELD" else "ACTIVE",
        currentIban = user.payoutIban,
        pendingIban = user.pendingIban,
        effectiveAt = user.pendingIbanEffectiveAt,
    )

    private companion object {
        val UUID_IN_TEXT: Regex = Regex("[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
    }

    private fun toView(listing: Listing, detection: ScamDetection, burst: Boolean): ListingView = ListingView(
        id = listing.id,
        title = listing.title,
        description = listing.description,
        priceCents = listing.priceCents,
        currency = listing.currency,
        status = listing.status,
        scam = detection.scam,
        reasons = detection.reasons,
        burstFlagged = burst,
    )
}
