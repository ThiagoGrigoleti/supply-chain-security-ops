package com.scso.reporting;

import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import com.scso.repository.entity.ScanEntity;
import com.scso.repository.entity.ScanVulnerabilityEntity;
import com.scso.repository.entity.VulnerabilityEntity;
import com.scso.vulnerability.Severity;

/**
 * Stateless formatting helpers shared by the Markdown and PDF reporters.
 *
 * <p>Pure functions only: every method depends solely on its arguments and the
 * static {@link ReportConfig}. Entities are treated as read-only. Null and
 * blank fields degrade gracefully to {@link ReportConfig#NOT_AVAILABLE}.
 *
 * <p>Note: the joined vulnerability data flowing in from a scan is a
 * {@link VulnerabilityEntity} (via {@link ScanVulnerabilityEntity}), not the
 * {@code Vulnerability} record, so the formatter binds to the entity.
 */
public final class ReportFormatter {

    private ReportFormatter() {
    }

    private static final DateTimeFormatter ISO = DateTimeFormatter.ISO_LOCAL_DATE_TIME;

    // --- Markdown building blocks ---

    /** Top-level document title (Markdown H1). */
    public static String formatTitle(String title) {
        return "# " + orNa(title) + "\n\n";
    }

    /** Generic section: H2 heading followed by raw content. */
    public static String formatSection(String heading, String content) {
        return "## " + orNa(heading) + "\n\n" + (content == null ? "" : content) + "\n";
    }

    /** Metadata block under the title: path, type, timestamp, status. */
    public static String formatHeader(ScanEntity scan) {
        String path = scan == null ? null : scan.getProjectPath();
        String type = scan == null ? null : scan.getProjectType();
        String status = scan == null ? null : scan.getScanStatus();
        return "**Project:** " + orNa(path) + "  \n"
                + "**Type:** " + orNa(type) + "  \n"
                + "**Scanned:** " + scannedAt(scan) + "  \n"
                + "**Status:** " + orNa(status) + "  \n\n";
    }

    /**
     * Summary section: dependency total, vulnerability total, and a per-severity
     * breakdown (only non-zero buckets are listed), highest severity first.
     */
    public static String formatSummary(ScanEntity scan, int dependencyCount,
            Map<Severity, Long> countsBySeverity) {
        Map<Severity, Long> counts = countsBySeverity == null ? Map.of() : countsBySeverity;
        long total = counts.values().stream().mapToLong(Long::longValue).sum();

        StringBuilder sb = new StringBuilder();
        sb.append("## Summary\n\n");
        sb.append("- **Total Dependencies:** ").append(dependencyCount).append("\n");
        sb.append("- **Vulnerabilities Found:** ").append(total).append("\n");
        for (Severity severity : ReportConfig.SEVERITY_ORDER) {
            long count = counts.getOrDefault(severity, 0L);
            if (count > 0) {
                sb.append("  - ").append(capitalize(severity.name())).append(": ").append(count).append("\n");
            }
        }
        sb.append("\n");
        return sb.toString();
    }

    /** A single vulnerability block. {@code dependencyDisplay} is "name version". */
    public static String formatVulnerability(VulnerabilityEntity vuln, String dependencyDisplay) {
        String id = orNa(vuln == null ? null : vuln.getId());
        Severity severity = parseSeverity(vuln == null ? null : vuln.getSeverity());
        String title = (vuln != null && notBlank(vuln.getTitle())) ? vuln.getTitle() : null;

        StringBuilder sb = new StringBuilder();
        sb.append("### ").append(id).append(" (").append(severity).append(")\n");
        if (title != null) {
            sb.append("**").append(title).append("**  \n");
        }
        sb.append("**Dependency:** ").append(orNa(dependencyDisplay)).append("  \n");
        sb.append("**Source:** ").append(orNa(vuln == null ? null : vuln.getSource())).append("  \n");
        sb.append("**CVSS Score:** ").append(cvss(vuln)).append("  \n");
        sb.append("**Description:** ").append(orNa(vuln == null ? null : vuln.getDescription())).append("  \n");
        sb.append("**Published:** ").append(published(vuln)).append("  \n");
        sb.append("**Recommendation:** ").append(recommendation(id, dependencyDisplay)).append("  \n\n");
        return sb.toString();
    }

    /** Footer with generation timestamp and tool version. */
    public static String formatFooter() {
        return "---\n\n"
                + "_Report generated at: " + LocalDateTime.now().format(ISO) + "_  \n"
                + "_Tool version: " + ReportConfig.TOOL_VERSION + "_\n";
    }

    /** Severity color as a hex string (for PDF rendering). */
    public static String severityColor(Severity severity) {
        if (severity == null) {
            return ReportConfig.COLOR_UNKNOWN;
        }
        return switch (severity) {
            case CRITICAL -> ReportConfig.COLOR_CRITICAL;
            case HIGH -> ReportConfig.COLOR_HIGH;
            case MEDIUM -> ReportConfig.COLOR_MEDIUM;
            case LOW -> ReportConfig.COLOR_LOW;
            case UNKNOWN -> ReportConfig.COLOR_UNKNOWN;
        };
    }

    // --- Aggregation helpers (pure) ---

    /**
     * Groups scan-vulnerability links by severity, ordered highest-first, with
     * each bucket sorted alphabetically by vulnerability id. Empty buckets are
     * omitted. Null/empty input yields an empty map.
     */
    public static Map<Severity, List<ScanVulnerabilityEntity>> groupBySeverity(
            List<ScanVulnerabilityEntity> vulns) {
        Map<Severity, List<ScanVulnerabilityEntity>> grouped = new LinkedHashMap<>();
        if (vulns == null) {
            return grouped;
        }
        for (Severity severity : ReportConfig.SEVERITY_ORDER) {
            List<ScanVulnerabilityEntity> bucket = new ArrayList<>();
            for (ScanVulnerabilityEntity sv : vulns) {
                if (sv != null && severityOf(sv) == severity) {
                    bucket.add(sv);
                }
            }
            if (!bucket.isEmpty()) {
                bucket.sort(Comparator.comparing(ReportFormatter::vulnId,
                        Comparator.nullsLast(Comparator.naturalOrder())));
                grouped.put(severity, bucket);
            }
        }
        return grouped;
    }

    /** Counts vulnerabilities per severity (all buckets, including zero). */
    public static Map<Severity, Long> countBySeverity(List<ScanVulnerabilityEntity> vulns) {
        Map<Severity, Long> counts = new LinkedHashMap<>();
        for (Severity severity : ReportConfig.SEVERITY_ORDER) {
            counts.put(severity, 0L);
        }
        if (vulns != null) {
            for (ScanVulnerabilityEntity sv : vulns) {
                if (sv != null) {
                    counts.merge(severityOf(sv), 1L, Long::sum);
                }
            }
        }
        return counts;
    }

    /** "name version" display string for a dependency link. */
    public static String dependencyDisplay(ScanVulnerabilityEntity sv) {
        if (sv == null || !notBlank(sv.getDependencyName())) {
            return ReportConfig.NOT_AVAILABLE;
        }
        String version = notBlank(sv.getDependencyVersion()) ? " " + sv.getDependencyVersion() : "";
        return sv.getDependencyName() + version;
    }

    /** Parses a severity name leniently; unknown/blank → {@link Severity#UNKNOWN}. */
    public static Severity parseSeverity(String value) {
        if (!notBlank(value)) {
            return Severity.UNKNOWN;
        }
        try {
            return Severity.valueOf(value.trim().toUpperCase(Locale.ROOT));
        } catch (IllegalArgumentException ignored) {
            return Severity.UNKNOWN;
        }
    }

    // --- internals ---

    private static Severity severityOf(ScanVulnerabilityEntity sv) {
        VulnerabilityEntity v = sv.getVulnerability();
        return parseSeverity(v == null ? null : v.getSeverity());
    }

    private static String vulnId(ScanVulnerabilityEntity sv) {
        VulnerabilityEntity v = sv.getVulnerability();
        return v == null ? null : v.getId();
    }

    private static String scannedAt(ScanEntity scan) {
        if (scan == null) {
            return ReportConfig.NOT_AVAILABLE;
        }
        LocalDateTime when = scan.getCompletedAt() != null ? scan.getCompletedAt()
                : scan.getStartedAt() != null ? scan.getStartedAt()
                : scan.getCreatedAt();
        return when == null ? ReportConfig.NOT_AVAILABLE : when.format(ISO);
    }

    private static String cvss(VulnerabilityEntity vuln) {
        if (vuln == null || vuln.getCvssScore() == null) {
            return ReportConfig.NOT_AVAILABLE;
        }
        return String.valueOf(vuln.getCvssScore());
    }

    private static String published(VulnerabilityEntity vuln) {
        if (vuln == null || vuln.getPublishedDate() == null) {
            return ReportConfig.NOT_AVAILABLE;
        }
        return vuln.getPublishedDate().toString();
    }

    private static String recommendation(String id, String dependencyDisplay) {
        if (ReportConfig.NOT_AVAILABLE.equals(dependencyDisplay)) {
            return "Review advisory " + id + " and upgrade the affected dependency to a patched version.";
        }
        return "Upgrade " + dependencyDisplay + " to a patched version; consult advisory " + id + ".";
    }

    private static String capitalize(String name) {
        if (!notBlank(name)) {
            return name;
        }
        String lower = name.toLowerCase(Locale.ROOT);
        return Character.toUpperCase(lower.charAt(0)) + lower.substring(1);
    }

    private static boolean notBlank(String s) {
        return s != null && !s.isBlank();
    }

    private static String orNa(String value) {
        return notBlank(value) ? value : ReportConfig.NOT_AVAILABLE;
    }
}
