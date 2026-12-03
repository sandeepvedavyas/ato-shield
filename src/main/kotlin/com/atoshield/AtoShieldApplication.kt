package com.atoshield

import com.atoshield.config.AtoProperties
import org.springframework.boot.autoconfigure.SpringBootApplication
import org.springframework.boot.context.properties.EnableConfigurationProperties
import org.springframework.boot.runApplication
import org.springframework.scheduling.annotation.EnableScheduling

@SpringBootApplication
@EnableScheduling
@EnableConfigurationProperties(AtoProperties::class)
class AtoShieldApplication

fun main(args: Array<String>) {
    runApplication<AtoShieldApplication>(*args)
}
