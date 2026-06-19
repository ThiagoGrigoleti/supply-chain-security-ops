package com.scso.repository;

import java.time.OffsetDateTime;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

@Entity
@Table(name = "scans")
public class ScanEntity {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(nullable = false, length = 1024)
    private String target;

    @Column(name = "report_format", nullable = false, length = 32)
    private String reportFormat;

    @Column(nullable = false, length = 32)
    private String status;

    @Column(name = "started_at", nullable = false)
    private OffsetDateTime startedAt;

    @Column(name = "finished_at")
    private OffsetDateTime finishedAt;

    protected ScanEntity() {
    }

    public ScanEntity(String target, String reportFormat, String status, OffsetDateTime startedAt) {
        this.target = target;
        this.reportFormat = reportFormat;
        this.status = status;
        this.startedAt = startedAt;
    }

    public Long getId() {
        return id;
    }

    public String getTarget() {
        return target;
    }

    public String getReportFormat() {
        return reportFormat;
    }

    public String getStatus() {
        return status;
    }

    public OffsetDateTime getStartedAt() {
        return startedAt;
    }

    public OffsetDateTime getFinishedAt() {
        return finishedAt;
    }

    public void finish(String finalStatus, OffsetDateTime finishedAt) {
        this.status = finalStatus;
        this.finishedAt = finishedAt;
    }
}
