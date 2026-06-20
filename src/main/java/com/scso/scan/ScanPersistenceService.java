package com.scso.scan;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import com.scso.repository.ScanRepository;
import com.scso.repository.VulnerabilityCatalogRepository;
import com.scso.repository.entity.DependencyEntity;
import com.scso.repository.entity.ScanEntity;
import com.scso.repository.entity.ScanVulnerabilityEntity;
import com.scso.repository.entity.VulnerabilityEntity;
import com.scso.util.Dependency;
import com.scso.vulnerability.Severity;
import com.scso.vulnerability.Vulnerability;

/**
 * Persists a scan and its results as one transactional unit.
 *
 * <p>Extracted from {@link ReportingOrchestrator} on purpose: Spring's
 * {@code @Transactional} is proxy-based, so a transactional persist invoked from
 * a sibling method of the same bean would bypass the proxy. Keeping it in its
 * own bean guarantees the whole graph — catalog rows, the scan, its
 * dependencies, and the scan↔vulnerability links — commits atomically.
 *
 * <p>The CVE-keyed {@link VulnerabilityEntity} catalog is saved <em>first</em>
 * (its {@code scan_vulnerabilities.vulnerability_id} FK is non-null and not
 * cascaded), and the managed instances returned by the save are what the links
 * reference. Returned {@link ScanEntity} objects are the in-memory graph built
 * here (plain collections), so the reporting layer can read them after the
 * transaction closes without tripping lazy initialization.
 */
@Service
public class ScanPersistenceService {

    static final String STATUS_COMPLETED = "COMPLETED";
    static final String STATUS_COMPLETED_EMPTY = "COMPLETED_EMPTY";
    static final String STATUS_FAILED = "FAILED";

    private static final int CATALOG_TTL_DAYS = 7;
    private static final int ERROR_MESSAGE_MAX_LENGTH = 1000;

    private final ScanRepository scanRepository;
    private final VulnerabilityCatalogRepository vulnerabilityCatalogRepository;

    public ScanPersistenceService(ScanRepository scanRepository,
            VulnerabilityCatalogRepository vulnerabilityCatalogRepository) {
        this.scanRepository = scanRepository;
        this.vulnerabilityCatalogRepository = vulnerabilityCatalogRepository;
    }

    /**
     * Persists a finished scan with its dependencies and aggregated
     * vulnerabilities. Status is {@code COMPLETED}, or {@code COMPLETED_EMPTY}
     * when no dependencies were discovered.
     */
    @Transactional
    public ScanEntity persistCompletedScan(
            String projectPath,
            String projectType,
            List<Dependency> dependencies,
            Map<Dependency, List<Vulnerability>> vulnerabilitiesByDependency,
            LocalDateTime startedAt) {

        ScanEntity scan = new ScanEntity(projectPath, projectType);
        scan.setStartedAt(startedAt);

        for (Dependency dependency : dependencies) {
            scan.addDependency(new DependencyEntity(
                    dependency.name(),
                    dependency.version(),
                    dependency.type() == null ? null : dependency.type().name(),
                    dependency.scope()));
        }

        // Collect distinct catalog entities by id, plus the per-dependency links.
        Map<String, VulnerabilityEntity> catalog = new LinkedHashMap<>();
        List<PendingLink> links = new ArrayList<>();
        for (Map.Entry<Dependency, List<Vulnerability>> entry : vulnerabilitiesByDependency.entrySet()) {
            Dependency dependency = entry.getKey();
            List<Vulnerability> vulnerabilities = entry.getValue();
            if (vulnerabilities == null) {
                continue;
            }
            for (Vulnerability vulnerability : vulnerabilities) {
                if (vulnerability == null || isBlank(vulnerability.id())) {
                    continue;
                }
                catalog.computeIfAbsent(vulnerability.id(), id -> toCatalogEntity(vulnerability));
                links.add(new PendingLink(vulnerability.id(), dependency.name(), dependency.version()));
            }
        }

        // Save the catalog first; reference the managed instances in the links.
        Map<String, VulnerabilityEntity> managed = new LinkedHashMap<>();
        for (VulnerabilityEntity entity : catalog.values()) {
            managed.put(entity.getId(), vulnerabilityCatalogRepository.save(entity));
        }
        for (PendingLink link : links) {
            scan.addScanVulnerability(new ScanVulnerabilityEntity(
                    managed.get(link.vulnerabilityId()),
                    link.dependencyName(),
                    link.dependencyVersion()));
        }

        scan.setScanStatus(dependencies.isEmpty() ? STATUS_COMPLETED_EMPTY : STATUS_COMPLETED);
        scan.setCompletedAt(LocalDateTime.now());
        scanRepository.save(scan);
        return scan;
    }

    /** Persists a {@code FAILED} scan record so the failure is visible in history. */
    @Transactional
    public ScanEntity persistFailedScan(
            String projectPath,
            String projectType,
            LocalDateTime startedAt,
            String errorMessage) {

        ScanEntity scan = new ScanEntity(projectPath, projectType);
        scan.setStartedAt(startedAt);
        scan.setScanStatus(STATUS_FAILED);
        scan.setErrorMessage(truncate(errorMessage));
        scan.setCompletedAt(LocalDateTime.now());
        scanRepository.save(scan);
        return scan;
    }

    private VulnerabilityEntity toCatalogEntity(Vulnerability vulnerability) {
        Severity severity = vulnerability.severity() == null ? Severity.UNKNOWN : vulnerability.severity();
        VulnerabilityEntity entity = new VulnerabilityEntity(
                vulnerability.id(),
                vulnerability.title(),
                severity.name(),
                vulnerability.cvssScore(),
                vulnerability.source());
        entity.setDescription(vulnerability.description());
        entity.setPublishedDate(vulnerability.publishedDate());
        entity.setCpeMatch(vulnerability.cpeMatch());
        entity.setExpiresAt(LocalDateTime.now().plusDays(CATALOG_TTL_DAYS));
        return entity;
    }

    private static String truncate(String value) {
        if (value == null) {
            return null;
        }
        return value.length() <= ERROR_MESSAGE_MAX_LENGTH
                ? value
                : value.substring(0, ERROR_MESSAGE_MAX_LENGTH);
    }

    private static boolean isBlank(String value) {
        return value == null || value.isBlank();
    }

    /** A scan↔vulnerability link awaiting the managed catalog entity. */
    private record PendingLink(String vulnerabilityId, String dependencyName, String dependencyVersion) {
    }
}
