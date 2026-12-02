package io.github.rmkrdev.entra.security.core.decision;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Duration;
import java.time.Instant;
import java.util.List;

import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

class AuditLoggerTest {

    private static final AuthDecision USER = new AuthDecision(Instant.parse("2026-10-19T06:00:00Z"), "trace-1",
            "success", "authorized", "user", "jwks", "tid-1", "oid-1", List.of("ROLE_A", "ROLE_B"), "GET",
            "/orders", Duration.ofNanos(412_000));

    @Test
    void jsonIsOneParseableObjectWithAllFields() throws Exception {
        String line = new AuditLogger(AuditLogger.Format.JSON).format(USER);
        assertThat(line).doesNotContain("\n");
        JsonNode json = new ObjectMapper().readTree(line);
        assertThat(json.get("ts").asString()).isEqualTo("2026-10-19T06:00:00Z");
        assertThat(json.get("traceId").asString()).isEqualTo("trace-1");
        assertThat(json.get("outcome").asString()).isEqualTo("success");
        assertThat(json.get("reason").asString()).isEqualTo("authorized");
        assertThat(json.get("tokenType").asString()).isEqualTo("user");
        assertThat(json.get("tid").asString()).isEqualTo("tid-1");
        assertThat(json.get("oid").asString()).isEqualTo("oid-1");
        assertThat(json.get("roles")).hasSize(2);
        assertThat(json.get("path").asString()).isEqualTo("/orders");
        assertThat(json.get("method").asString()).isEqualTo("GET");
        assertThat(json.get("authMs").asDouble()).isEqualTo(0.412);
    }

    @Test
    void flatIsASingleKeyValueLineAndServicesUseAppid() {
        AuthDecision service = new AuthDecision(USER.timestamp(), "t", "forbidden", "access_denied", "service",
                "jwks", "tid-1", "app-1", List.of(), "POST", "/a b\"\n", Duration.ofMillis(1));
        String line = new AuditLogger(AuditLogger.Format.FLAT).format(service);
        assertThat(line).startsWith("ts=2026-10-19T06:00:00Z traceId=t outcome=forbidden reason=access_denied "
                + "tokenType=service").contains(" appid=app-1 ").contains("roles=\"\"")
                .contains("path=\"/a b\\\"_\"").endsWith("authMs=1.000").doesNotContain("oid=").doesNotContain("\n");
    }

    @Test
    void jsonEscapesAndSkipsNulls() throws Exception {
        AuthDecision missing = new AuthDecision(USER.timestamp(), "t", "unauthenticated", "missing", "none", "jwks",
                null, null, null, "GET", "/x\"\\\t\r\n\u0001", Duration.ZERO);
        AuditLogger logger = new AuditLogger(null, LoggerFactory.getLogger("test"));
        String line = logger.format(missing);
        assertThat(line).doesNotContain("\"tid\"").doesNotContain("\"oid\"");
        assertThat(new ObjectMapper().readTree(line).get("path").asString()).isEqualTo("/x\"\\\t\r\n\u0001");
        logger.onDecision(missing);
    }

    @Test
    void flatAndOnDecisionNeutralizeControlAndUnicodeLineSeparators() {
        AuthDecision injected = new AuthDecision(USER.timestamp(), "t\u007f1", "forbidden", "access_denied",
                "user", "jwks", "tid-1", "oid-1", List.of("ROLE_A\u2028"), "GET", "/orders\r\n\u2029next",
                Duration.ofMillis(2));
        Logger logback = (Logger) LoggerFactory.getLogger("test.audit.sanitizer");
        logback.setLevel(Level.INFO);
        ListAppender<ILoggingEvent> appender = new ListAppender<>();
        appender.start();
        logback.addAppender(appender);
        try {
            AuditLogger flatLogger = new AuditLogger(AuditLogger.Format.FLAT, logback);
            String formatted = flatLogger.format(injected);
            assertThat(formatted).doesNotContain("\r").doesNotContain("\n")
                    .doesNotContain("\u007f").doesNotContain("\u2028").doesNotContain("\u2029")
                    .contains("traceId=\"t_1\"").contains("path=\"/orders___next\"");

            flatLogger.onDecision(injected);
            assertThat(appender.list).hasSize(1);
            assertThat(appender.list.get(0).getFormattedMessage()).isEqualTo(formatted);
        }
        finally {
            logback.detachAppender(appender);
        }
    }
}
