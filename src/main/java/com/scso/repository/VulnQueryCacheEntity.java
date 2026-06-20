package com.scso.repository;

import java.time.OffsetDateTime;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

/**
 * One row per executed lookup ({@code dependencyName + " " + version}). Marks
 * when the query was run and when it expires, enabling both freshness checks
 * and negative caching (a query with zero matching {@link VulnerabilityEntity}
 * rows is a valid "no known vulnerabilities" result, not a cache miss).
 */
@Entity
@Table(name = "vuln_query_cache")
public class VulnQueryCacheEntity {

    @Id
    @Column(name = "query_key", length = 512)
    private String queryKey;

    @Column(name = "fetched_at", nullable = false)
    private OffsetDateTime fetchedAt;

    @Column(name = "expires_at", nullable = false)
    private OffsetDateTime expiresAt;

    protected VulnQueryCacheEntity() {
    }

    public VulnQueryCacheEntity(String queryKey, OffsetDateTime fetchedAt, OffsetDateTime expiresAt) {
        this.queryKey = queryKey;
        this.fetchedAt = fetchedAt;
        this.expiresAt = expiresAt;
    }

    public String getQueryKey() {
        return queryKey;
    }

    public OffsetDateTime getFetchedAt() {
        return fetchedAt;
    }

    public OffsetDateTime getExpiresAt() {
        return expiresAt;
    }
}
