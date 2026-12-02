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
        Logger logback = (Logger) LoggerFactory.getLogger("test.safeclaim.disabled");
        logback.setLevel(Level.DEBUG);
        ListAppender<ILoggingEvent> appender = new ListAppender<>();
        appender.start();
        logback.addAppender(appender);
        try {
            SafeClaimLogger claimLogger = new SafeClaimLogger(false, logback);
            claimLogger.log(sampleJwt("https://issuer.example"), samplePrincipal("abcdef123456", "https://issuer.example"));
            assertThat(appender.list).isEmpty();
        }
        finally {
            logback.detachAppender(appender);
        }
    }

    @Test
    void masksObjectIdLogsGroupCountAndSanitizesClaims() {
        Logger logback = (Logger) LoggerFactory.getLogger("test.safeclaim.enabled");
        logback.setLevel(Level.DEBUG);
        ListAppender<ILoggingEvent> appender = new ListAppender<>();
        appender.start();
        logback.addAppender(appender);
        try {
            SafeClaimLogger claimLogger = new SafeClaimLogger(true, logback);
            String dirtyIssuer = "https://login.microsoftonline.com/tid/v2.0\r\nFAKE_LOG";
            Jwt jwt = sampleJwt(dirtyIssuer);
            EntraPrincipal principal = new EntraPrincipal(
                    PrincipalType.USER,
                    "tid-1\n",
                    "12345678-90ab-cdef-1234-567890abcdef",
                    "sub-1",
                    "app-1\r",
                    "Hidden Display Name",
                    "hidden@example.com",
                    Set.of("ROLE_READ\n"),
                    Set.of("Read"),
                    Set.of("g1", "g2"),
                    Set.of("Orders.Read\u2028"),
                    "2.0");

            claimLogger.log(jwt, principal);

            assertThat(appender.list).hasSize(1);
            String msg = appender.list.get(0).getFormattedMessage();
            assertThat(msg)
                    .contains("oid=12345678****")
                    .contains("groups=2")
                    .contains("iss=https://login.microsoftonline.com/tid/v2.0__FAKE_LOG")
                    .contains("tid=tid-1_")
                    .contains("appid=app-1_")
                    .contains("roles=[ROLE_READ_]")
                    .contains("scopes=[Orders.Read_]")
                    .doesNotContain("\r")
                    .doesNotContain("\n")
                    .doesNotContain("\u2028")
                    .doesNotContain("Hidden Display Name")
                    .doesNotContain("hidden@example.com")
                    .doesNotContain("raw-token-secret");
        }
        finally {
            logback.detachAppender(appender);
        }
    }

    @Test
    void maskTruncatesShortAndNullValues() {
        assertThat(SafeClaimLogger.mask(null)).isNull();
        assertThat(SafeClaimLogger.mask("short")).isEqualTo("****");
        assertThat(SafeClaimLogger.mask("12345678")).isEqualTo("****");
        assertThat(SafeClaimLogger.mask("123456789")).isEqualTo("12345678****");
    }

    private static Jwt sampleJwt(String issuer) {
        return Jwt.withTokenValue("raw-token-secret")
                .header("alg", "RS256")
                .claim("iss", issuer)
                .claim("sub", "sub-1")
                .issuedAt(Instant.parse("2026-10-19T06:00:00Z"))
                .expiresAt(Instant.parse("2026-10-19T07:00:00Z"))
                .build();
    }

    private static EntraPrincipal samplePrincipal(String oid, String issuer) {
        return new EntraPrincipal(
                PrincipalType.USER,
                "tid-1",
                oid,
                "sub-1",
                "app-1",
                "Name",
                "user@example.com",
                Set.of("ROLE_USER"),
                Set.of("User"),
                Set.of("group-1"),
                Set.of("api.read"),
                "2.0");
    }
}
