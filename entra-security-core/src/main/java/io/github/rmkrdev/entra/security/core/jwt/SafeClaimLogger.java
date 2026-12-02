package io.github.rmkrdev.entra.security.core.jwt;

import java.util.Collection;
import java.util.List;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.oauth2.jwt.Jwt;

import io.github.rmkrdev.entra.security.core.principal.EntraPrincipal;

/**
 * Logs a privacy-safe summary of an authenticated token at DEBUG level.
 * <p>
 * Never logs the raw token, names, usernames or e-mail addresses. Object ids are truncated.
 */
public final class SafeClaimLogger {

    private final Logger logger;
    private final boolean enabled;

    public SafeClaimLogger(boolean enabled) {
        this(enabled, LoggerFactory.getLogger(SafeClaimLogger.class));
    }

    SafeClaimLogger(boolean enabled, Logger logger) {
        this.enabled = enabled;
        this.logger = logger;
    }

    public void log(Jwt jwt, EntraPrincipal principal) {
        if (!enabled || !logger.isDebugEnabled() || principal == null) {
            return;
        }
        String issuer = jwt == null ? null : jwt.getClaimAsString("iss");
        logger.debug("Entra token accepted: type={} oid={} appid={} tid={} ver={} iss={} roles={} groups={} scopes={}",
                principal.type(),
                sanitize(mask(principal.objectId())),
                sanitize(principal.appId()),
                sanitize(principal.tenantId()),
                normalizeVersion(principal.tokenVersion()),
                sanitize(issuer),
                sanitizeAll(principal.roles()),
                principal.groups().size(),
                sanitizeAll(principal.scopes()));
    }

    static String normalizeVersion(String value) {
        if (value == null) {
            return null;
        }
        if ("1.0".equals(value)) {
            return "1.0";
        }
        if ("2.0".equals(value)) {
            return "2.0";
        }
        return "other";
    }

    static String mask(String value) {
        if (value == null) {
            return null;
        }
        return value.length() <= 8 ? "****" : value.substring(0, 8) + "****";
    }

    static String sanitize(String value) {
        if (value == null) {
            return null;
        }
        return value.replace('\r', '_')
                .replace('\n', '_')
                .replaceAll("[\\x00-\\x1f\\x7f\\u0085\\u2028\\u2029]", "_");
    }

    private static List<String> sanitizeAll(Collection<String> values) {
        if (values == null || values.isEmpty()) {
            return List.of();
        }
        return values.stream().map(SafeClaimLogger::sanitize).toList();
    }
}
