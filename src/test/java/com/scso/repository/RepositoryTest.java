package com.scso.repository;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.LocalDate;
import java.time.LocalDateTime;
import java.util.List;
import java.util.UUID;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.jdbc.AutoConfigureTestDatabase;
import org.springframework.boot.test.autoconfigure.orm.jpa.DataJpaTest;
import org.springframework.boot.test.autoconfigure.orm.jpa.TestEntityManager;
import org.springframework.test.context.TestPropertySource;

import com.scso.repository.entity.DependencyEntity;
import com.scso.repository.entity.ScanEntity;
import com.scso.repository.entity.ScanVulnerabilityEntity;
import com.scso.repository.entity.VulnerabilityEntity;

/**
 * Persistence-layer tests for the scan-history aggregate. Runs against an
 * in-memory H2 in PostgreSQL mode, built from the real {@code schema.sql}
 * (ddl-auto=none), so the tests exercise the shipped DDL — including indexes.
 */
@DataJpaTest
@AutoConfigureTestDatabase(replace = AutoConfigureTestDatabase.Replace.NONE)
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:scso_repo_test;MODE=PostgreSQL;DB_CLOSE_DELAY=-1",
        "spring.datasource.driver-class-name=org.h2.Driver",
        "spring.datasource.username=sa",
        "spring.datasource.password=",
        "spring.jpa.hibernate.ddl-auto=none",
        "spring.sql.init.mode=always"
})
class RepositoryTest {

    @Autowired
    private ScanRepository scanRepository;

    @Autowired
    private DependencyRepository dependencyRepository;

    @Autowired
    private VulnerabilityCatalogRepository vulnerabilityCatalogRepository;

    @Autowired
    private TestEntityManager entityManager;

    @Test
    @DisplayName("ScanEntity round-trips through save and findById")
    void scanEntity_crud_persistsAndReads() {
        ScanEntity scan = new ScanEntity("/srv/project", "MAVEN");
        scan.setScanStatus("COMPLETED");
        scan.setStartedAt(LocalDateTime.now());
        scan.setCompletedAt(LocalDateTime.now());

        UUID id = scanRepository.save(scan).getId();
        flushAndClear();

        ScanEntity found = scanRepository.findById(id).orElseThrow();
        assertThat(found.getProjectPath()).isEqualTo("/srv/project");
        assertThat(found.getProjectType()).isEqualTo("MAVEN");
        assertThat(found.getScanStatus()).isEqualTo("COMPLETED");
        assertThat(found.getCreatedAt()).isNotNull();
    }

    @Test
    @DisplayName("Deleting a scan cascades to its dependencies")
    void scanEntity_delete_cascadesToDependencies() {
        ScanEntity scan = new ScanEntity("/srv/project", "NPM");
        scan.addDependency(new DependencyEntity("axios", "1.6.2", "NPM", "production"));
        scan.addDependency(new DependencyEntity("lodash", "4.17.20", "NPM", "production"));
        UUID id = scanRepository.save(scan).getId();
        flushAndClear();

        assertThat(dependencyRepository.findByScanId(id)).hasSize(2);

        scanRepository.deleteById(id);
        flushAndClear();

        assertThat(scanRepository.findById(id)).isEmpty();
        assertThat(dependencyRepository.findByScanId(id)).isEmpty();
    }

    @Test
    @DisplayName("VulnerabilityEntity catalog saves and reads by CVE id")
    void vulnerabilityCatalog_crud_persistsAndReads() {
        VulnerabilityEntity vuln = new VulnerabilityEntity(
                "CVE-2021-44228", "Log4Shell", "CRITICAL", 10.0, "NVD");
        vuln.setPublishedDate(LocalDate.of(2021, 12, 10));
        vuln.setExpiresAt(LocalDateTime.now().plusDays(7));

        vulnerabilityCatalogRepository.save(vuln);
        flushAndClear();

        VulnerabilityEntity found = vulnerabilityCatalogRepository.findById("CVE-2021-44228").orElseThrow();
        assertThat(found.getTitle()).isEqualTo("Log4Shell");
        assertThat(found.getCvssScore()).isEqualTo(10.0);
        assertThat(found.getSource()).isEqualTo("NVD");
    }

    @Test
    @DisplayName("ScanVulnerability links a scan to a catalog vulnerability (FK integrity)")
    void scanVulnerability_relationship_persists() {
        VulnerabilityEntity vuln = vulnerabilityCatalogRepository.save(new VulnerabilityEntity(
                "CVE-2021-44228", "Log4Shell", "CRITICAL", 10.0, "NVD"));

        ScanEntity scan = new ScanEntity("/srv/project", "MAVEN");
        scan.addScanVulnerability(new ScanVulnerabilityEntity(vuln, "log4j-core", "2.14.0"));
        UUID id = scanRepository.save(scan).getId();
        flushAndClear();

        ScanEntity found = scanRepository.findById(id).orElseThrow();
        assertThat(found.getScanVulnerabilities()).hasSize(1);
        ScanVulnerabilityEntity link = found.getScanVulnerabilities().get(0);
        assertThat(link.getDependencyName()).isEqualTo("log4j-core");
        assertThat(link.getDependencyVersion()).isEqualTo("2.14.0");
        assertThat(link.getVulnerability().getId()).isEqualTo("CVE-2021-44228");
    }

    @Test
    @DisplayName("findByProjectPathOrderByCreatedAtDesc returns newest scan first")
    void findByProjectPath_returnsDescByCreatedAt() {
        ScanEntity older = new ScanEntity("/srv/app", "MAVEN");
        older.setCreatedAt(LocalDateTime.now().minusHours(2));
        ScanEntity newer = new ScanEntity("/srv/app", "MAVEN");
        newer.setCreatedAt(LocalDateTime.now());
        scanRepository.save(older);
        scanRepository.save(newer);
        flushAndClear();

        List<ScanEntity> scans = scanRepository.findByProjectPathOrderByCreatedAtDesc("/srv/app");
        assertThat(scans).hasSize(2);
        assertThat(scans.get(0).getId()).isEqualTo(newer.getId());
        assertThat(scans.get(1).getId()).isEqualTo(older.getId());
    }

    @Test
    @DisplayName("findBySeverityOrderByPublishedDateDesc filters by severity, newest published first")
    void findBySeverity_returnsCriticalsNewestFirst() {
        VulnerabilityEntity oldCrit = new VulnerabilityEntity("CVE-2019-0001", "Old", "CRITICAL", 9.8, "NVD");
        oldCrit.setPublishedDate(LocalDate.of(2019, 1, 1));
        VulnerabilityEntity newCrit = new VulnerabilityEntity("CVE-2023-0001", "New", "CRITICAL", 9.9, "NVD");
        newCrit.setPublishedDate(LocalDate.of(2023, 1, 1));
        VulnerabilityEntity high = new VulnerabilityEntity("CVE-2022-0001", "High", "HIGH", 7.5, "NVD");
        high.setPublishedDate(LocalDate.of(2022, 1, 1));
        vulnerabilityCatalogRepository.saveAll(List.of(oldCrit, newCrit, high));
        flushAndClear();

        List<VulnerabilityEntity> criticals =
                vulnerabilityCatalogRepository.findBySeverityOrderByPublishedDateDesc("CRITICAL");
        assertThat(criticals).extracting(VulnerabilityEntity::getId)
                .containsExactly("CVE-2023-0001", "CVE-2019-0001");
    }

    @Test
    @DisplayName("schema.sql indexes exist for the scan-history tables")
    void indexes_areCreatedOnStartup() {
        @SuppressWarnings("unchecked")
        List<String> indexNames = entityManager.getEntityManager()
                .createNativeQuery("SELECT UPPER(INDEX_NAME) FROM INFORMATION_SCHEMA.INDEXES")
                .getResultList();

        assertThat(indexNames).contains(
                "IDX_SCANS_STATUS",
                "IDX_SCANS_CREATED",
                "IDX_DEPENDENCIES_SCAN",
                "IDX_DEPENDENCIES_NAME_VERSION",
                "IDX_VULN_CATALOG_SEVERITY",
                "IDX_SCAN_VULNERABILITIES_SCAN");
    }

    private void flushAndClear() {
        entityManager.flush();
        entityManager.clear();
    }
}
