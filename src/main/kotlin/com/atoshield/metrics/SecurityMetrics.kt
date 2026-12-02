package com.atoshield.metrics

import io.micrometer.core.instrument.Counter
import io.micrometer.core.instrument.DistributionSummary
import io.micrometer.core.instrument.MeterRegistry
import org.springframework.stereotype.Component

interface SecurityMetrics {
    fun increment(name: String, vararg tags: String)

    fun recordRisk(score: Int)
}

object NopMetrics : SecurityMetrics {
    override fun increment(name: String, vararg tags: String) = Unit

    override fun recordRisk(score: Int) = Unit
}

@Component
class MicrometerSecurityMetrics(private val registry: MeterRegistry) : SecurityMetrics {
    private val risk = DistributionSummary.builder("ato.risk.score")
        .baseUnit("points")
        .publishPercentileHistogram()
        .register(registry)

    override fun increment(name: String, vararg tags: String) {
        Counter.builder(name).tags(*tags).register(registry).increment()
    }

    override fun recordRisk(score: Int) {
        risk.record(score.toDouble())
    }
}
