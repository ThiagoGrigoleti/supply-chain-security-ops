package com.scso.scan;

/**
 * Raised when a scan cannot complete: the project path is invalid, dependency
 * resolution fails, or the scan cannot be persisted. The CLI maps this to a
 * non-zero exit code. A {@code FAILED} scan record is persisted (best effort)
 * before this is thrown, so failures remain visible in scan history.
 */
public class ScanExecutionException extends RuntimeException {

    public ScanExecutionException(String message, Throwable cause) {
        super(message, cause);
    }
}
