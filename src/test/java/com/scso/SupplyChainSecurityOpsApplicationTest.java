package com.scso;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;

@SpringBootTest(
        args = "--help",
        properties = {
                "debug=false",
                "spring.datasource.url=jdbc:h2:mem:scso-test;MODE=PostgreSQL;DB_CLOSE_DELAY=-1"
        })
class SupplyChainSecurityOpsApplicationTest {

    @Test
    void contextLoads() {
    }

    @Test
    void suppressesNonBooleanDebugEnvironmentValues() {
        assertThat(SupplyChainSecurityOpsApplication.shouldSuppressSpringDebug("release", null)).isTrue();
        assertThat(SupplyChainSecurityOpsApplication.shouldSuppressSpringDebug("true", null)).isFalse();
        assertThat(SupplyChainSecurityOpsApplication.shouldSuppressSpringDebug("false", null)).isFalse();
        assertThat(SupplyChainSecurityOpsApplication.shouldSuppressSpringDebug(null, null)).isFalse();
        assertThat(SupplyChainSecurityOpsApplication.shouldSuppressSpringDebug("release", "true")).isFalse();
    }
}
