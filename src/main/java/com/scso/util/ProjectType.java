package com.scso.util;

public enum ProjectType {
    MAVEN("pom.xml"),
    NPM("package.json"),
    COMPOSER("composer.json");

    private final String configFile;

    ProjectType(String configFile) {
        this.configFile = configFile;
    }

    public String getConfigFile() {
        return configFile;
    }
}
