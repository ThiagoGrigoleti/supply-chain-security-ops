package com.scso.scan;

import java.util.Map;
import java.util.UUID;

import com.scso.vulnerability.Severity;

/**
 * Outcome of a full end-to-end scan run, returned by {@link ReportingOrchestrator}.
 *
 * <p>Pure value type carrying everything the CLI needs to print a summary:
 * the persisted scan id, dependency/vulnerability counts, the per-severity
 * breakdown, the generated report paths (nullable when a format was skipped or
 * failed), and the wall-clock duration.
 */
public record ScanResult(
        UUID scanId,
        int dependencyCount,
        int vulnerabilityCount,
        Map<Severity, Long> vulnerabilitiesBySeverity,
        String markdownPath,
        String pdfPath,
        long durationMs) {
}
