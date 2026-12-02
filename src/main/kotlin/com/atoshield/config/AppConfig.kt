package com.atoshield.config

import com.atoshield.ai.DeterministicLlmClient
import com.atoshield.ai.LlmClient
import com.atoshield.ai.LlmOutputValidator
import com.atoshield.ai.OpenAiCompatibleClient
import com.atoshield.ai.RoutingLlmClient
import com.atoshield.auth.DelayExecutor
import com.atoshield.metrics.SecurityMetrics
import com.atoshield.policy.IpReputation
import com.atoshield.policy.StubGeoIp
import com.atoshield.policy.StubIpReputation
import org.apache.kafka.clients.admin.NewTopic
import org.springframework.context.annotation.Bean
import org.springframework.context.annotation.Configuration
import org.springframework.context.annotation.Primary
import org.springframework.http.client.JdkClientHttpRequestFactory
import org.springframework.web.client.RestClient
import java.net.http.HttpClient
import java.time.Clock
import java.time.Duration

@Configuration
class AppConfig {
    @Bean
    fun clock(): Clock = Clock.systemUTC()

    @Bean
    fun stubGeoIp(): StubGeoIp = StubGeoIp()

    @Bean
    fun ipReputation(): IpReputation = StubIpReputation()

    @Bean
    fun delayExecutor(): DelayExecutor = DelayExecutor { millis ->
        if (millis > 0) Thread.sleep(millis)
    }

    @Bean
    fun loginTopic(properties: AtoProperties): NewTopic = NewTopic(properties.kafka.loginTopic, 1, 1.toShort())

    @Bean
    fun riskTopic(properties: AtoProperties): NewTopic = NewTopic(properties.kafka.riskTopic, 1, 1.toShort())

    @Bean
    fun llmOutputValidator(): LlmOutputValidator = LlmOutputValidator()

    @Bean
    fun deterministicLlmClient(properties: AtoProperties): DeterministicLlmClient =
        DeterministicLlmClient(properties.market.vehicleFloorCents)

    @Bean
    @Primary
    fun llmClient(
        properties: AtoProperties,
        fallback: DeterministicLlmClient,
        metrics: SecurityMetrics,
    ): LlmClient {
        val remote = if (properties.ai.apiKey.isNotBlank() && properties.ai.baseUrl.isNotBlank()) {
            val http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(3)).build()
            val factory = JdkClientHttpRequestFactory(http)
            factory.setReadTimeout(Duration.ofSeconds(8))
            val rest = RestClient.builder()
                .baseUrl(properties.ai.baseUrl.trimEnd('/'))
                .defaultHeader("Authorization", "Bearer ${properties.ai.apiKey}")
                .requestFactory(factory)
                .build()
            OpenAiCompatibleClient(rest, properties.ai.model)
        } else {
            null
        }
        return RoutingLlmClient(remote, fallback, properties.ai.mode, metrics)
    }
}
