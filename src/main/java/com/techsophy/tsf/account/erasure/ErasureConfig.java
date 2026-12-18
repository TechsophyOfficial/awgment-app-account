package com.techsophy.tsf.account.erasure;

import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import java.time.Clock;

/** Supplies the clock used to time the cooling-off period, so tests can control it. */
@Configuration
public class ErasureConfig {

    @Bean
    @ConditionalOnMissingBean(Clock.class)
    public Clock erasureClock() {
        return Clock.systemUTC();
    }
}
