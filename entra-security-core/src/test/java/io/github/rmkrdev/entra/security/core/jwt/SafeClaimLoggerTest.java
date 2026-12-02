package io.github.rmkrdev.entra.security.core.jwt;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Instant;
import java.util.Set;

import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;
import org.springframework.security.oauth2.jwt.Jwt;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import io.github.rmkrdev.entra.security.core.principal.EntraPrincipal;
import io.github.rmkrdev.entra.security.core.principal.PrincipalType;

class SafeClaimLoggerTest {

    @Test
    void doesNothingWhenDisabled() {
        Logger logback = (Logger) LoggerFactory.getLogger(SafeClaimLogger.class);
        Level previous = logback.getLevel();
        logback.setLevel(Level.DEBUG);
        ListAppender<ILoggingEvent> appender = new ListAppender<>();
        appender.start();
        logback.addAppender(appender);
        try {
            new SafeClaimLogger(false).log(sampleJwt(), samplePrincipal("abcdef123456"));
            assertThat(appender.list).isEmpty();
        }
        finally {
            logback.detachAppender(appender);
            logback.setLevel(previous);
        }
    }

    @Test
    void masksObjectIdAndLogsGroupCountWithoutPii() {
        Logger logback = (Logger) LoggerFactory.getLogger(SafeClaimLogger.class);
        Level previous = logback.getLevel();
        logback.setLevel(Level.DEBUG);
        ListAppender<ILoggingEvent> appender = new ListAppender<>();
        appender.start();
        logback.addAppender(appender);
        try {
            new SafeClaimLogger(true).log(sampleJwt(), samplePrincipal("12345678-90ab-cdef-1234-567890abcdef"));
            assertThat(appender.list).hasSize(1);
            String msg = appender.list.get(0).getFormattedMessage();
            assertThat(msg)
                    .contains("oid=12345678****")
                    .contains("groups=2")
                    .contains("iss=https://login.microsoftonline.com/tid-1/v2.0")
                    .doesNotContain("Hidden Display Name")
                    .doesNotContain("hidden@example.com")
                    .doesNotContain("raw-token-secret");
        }
        finally {
            logback.detachAppender(appender);
            logback.setLevel(previous);
        }
    }

    @Test
    void maskTruncatesShortAndNullValues() {
        assertThat(SafeClaimLogger.mask(null)).isNull();
        assertThat(SafeClaimLogger.mask("short")).isEqualTo("****");
        assertThat(SafeClaimLogger.mask("12345678")).isEqualTo("****");
        assertThat(SafeClaimLogger.mask("123456789")).isEqualTo("12345678****");
    }

    private static Jwt sampleJwt() {
        return Jwt.withTokenValue("raw-token-secret")
                .header("alg", "RS256")
                .claim("iss", "https://login.microsoftonline.com/tid-1/v2.0")
                .claim("sub", "sub-1")
                .issuedAt(Instant.parse("2026-10-19T06:00:00Z"))
                .expiresAt(Instant.parse("2026-10-19T07:00:00Z"))
                .build();
    }

    private static EntraPrincipal samplePrincipal(String oid) {
        return new EntraPrincipal(
                PrincipalType.USER,
                "tid-1",
                oid,
                "sub-1",
                "app-1",
                "Hidden Display Name",
                "hidden@example.com",
                Set.of("ROLE_USER"),
                Set.of("User"),
                Set.of("group-1", "group-2"),
                Set.of("api.read"),
                "2.0");
    }
}
