package com.scso.reporting;

import java.util.List;

import com.scso.vulnerability.Severity;

/**
 * Static configuration for the reporting layer: output location, tool version,
 * PDF layout metrics, and severity color palette. Holds constants only — no
 * state, no behavior. Colors are hex strings so they serialize cleanly into
 * Markdown and convert to RGB for PDFBox.
 */
public final class ReportConfig {

    private ReportConfig() {
    }

    /** Default directory (relative to CWD) where reports are written. */
    public static final String OUTPUT_DIR = "cli-output";

    /** Tool version, surfaced in report footers. */
    public static final String TOOL_VERSION = "0.1.0";

    /** Fallback id used when a report is generated without a scan. */
    public static final String UNKNOWN_SCAN_ID = "unknown-scan";

    /** Placeholder for missing/null values. */
    public static final String NOT_AVAILABLE = "N/A";

    // --- PDF layout (points; 72pt = 1 inch) ---

    /** A4 page margin: 1 inch. */
    public static final float PAGE_MARGIN = 72f;

    public static final float TITLE_FONT_SIZE = 24f;
    public static final float SECTION_FONT_SIZE = 16f;
    public static final float CONTENT_FONT_SIZE = 11f;

    /** Vertical gap added below each rendered line. */
    public static final float LINE_GAP = 6f;

    // --- Severity palette (hex) ---

    public static final String COLOR_CRITICAL = "#d32f2f";
    public static final String COLOR_HIGH = "#f57c00";
    public static final String COLOR_MEDIUM = "#fbc02d";
    public static final String COLOR_LOW = "#388e3c";
    public static final String COLOR_UNKNOWN = "#757575";
    public static final String COLOR_TEXT = "#000000";

    /** Display order, highest severity first. */
    public static final List<Severity> SEVERITY_ORDER = List.of(
            Severity.CRITICAL,
            Severity.HIGH,
            Severity.MEDIUM,
            Severity.LOW,
            Severity.UNKNOWN);
}
