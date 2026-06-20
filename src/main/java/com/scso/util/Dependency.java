package com.scso.util;

public record Dependency(String name, String version, ProjectType type, String scope) {

    public Dependency(String name, String version, ProjectType type) {
        this(name, version, type, null);
    }
}
