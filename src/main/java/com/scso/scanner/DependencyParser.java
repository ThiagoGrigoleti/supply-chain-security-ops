package com.scso.scanner;

import java.io.IOException;
import java.io.Reader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Objects;

import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.parsers.ParserConfigurationException;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParseException;
import com.google.gson.JsonParser;
import com.scso.util.Dependency;
import com.scso.util.ProjectType;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.Node;
import org.w3c.dom.NodeList;
import org.xml.sax.ErrorHandler;
import org.xml.sax.SAXException;
import org.xml.sax.SAXParseException;

@Service
public class DependencyParser {

    private static final Logger log = LoggerFactory.getLogger(DependencyParser.class);

    public List<Dependency> parse(String projectPath) {
        Path path = resolveExistingPath(projectPath);
        ProjectType projectType = detectProjectType(path);
        log.debug("Detected {} project at {}", projectType, path);

        return switch (projectType) {
            case MAVEN -> parseMaven(path);
            case NPM -> parseNpm(path);
            case COMPOSER -> parseComposer(path);
        };
    }

    public List<Dependency> parse(Path projectPath) {
        Objects.requireNonNull(projectPath, "projectPath must not be null");
        return parse(projectPath.toString());
    }

    ProjectType detectProjectType(String projectPath) {
        return detectProjectType(resolveExistingPath(projectPath));
    }

    private ProjectType detectProjectType(Path path) {
        if (Files.isRegularFile(path)) {
            return detectProjectTypeFromFile(path);
        }

        if (Files.exists(path.resolve("pom.xml"))) {
            return ProjectType.MAVEN;
        }
        if (Files.exists(path.resolve("package-lock.json")) || Files.exists(path.resolve("package.json"))) {
            return ProjectType.NPM;
        }
        if (Files.exists(path.resolve("composer.lock")) || Files.exists(path.resolve("composer.json"))) {
            return ProjectType.COMPOSER;
        }

        throw new IllegalArgumentException("Could not detect project type for path: " + path);
    }

    private ProjectType detectProjectTypeFromFile(Path path) {
        String fileName = path.getFileName().toString();
        return switch (fileName) {
            case "pom.xml" -> ProjectType.MAVEN;
            case "package.json", "package-lock.json" -> ProjectType.NPM;
            case "composer.json", "composer.lock" -> ProjectType.COMPOSER;
            default -> throw new IllegalArgumentException("Could not detect project type for file: " + path);
        };
    }

    private List<Dependency> parseMaven(Path projectPath) {
        Path pomPath = resolveManifest(projectPath, "pom.xml");

        try {
            DocumentBuilderFactory factory = secureDocumentBuilderFactory();
            var documentBuilder = factory.newDocumentBuilder();
            documentBuilder.setErrorHandler(silentErrorHandler());
            Document document = documentBuilder.parse(pomPath.toFile());
            Element dependenciesElement = firstDirectChild(document.getDocumentElement(), "dependencies");
            List<Element> dependencyNodes = directChildren(dependenciesElement, "dependency");
            List<Dependency> dependencies = new ArrayList<>();

            for (Element dependency : dependencyNodes) {
                String groupId = childText(dependency, "groupId");
                String artifactId = childText(dependency, "artifactId");
                String version = childText(dependency, "version");
                String scope = childText(dependency, "scope");

                if (isBlank(groupId) || isBlank(artifactId)) {
                    continue;
                }

                dependencies.add(new Dependency(
                        groupId + ":" + artifactId,
                        version,
                        ProjectType.MAVEN,
                        isBlank(scope) ? "compile" : scope));
            }

            return dependencies;
        } catch (ParserConfigurationException | SAXException | IOException exception) {
            throw new RuntimeException("Failed to parse Maven project at " + pomPath, exception);
        }
    }

    private List<Dependency> parseNpm(Path projectPath) {
        Path manifestPath = resolveManifest(projectPath, "package-lock.json", "package.json");
        JsonObject json = readJson(manifestPath, "npm");

        if ("package-lock.json".equals(manifestPath.getFileName().toString())) {
            return parsePackageLock(json);
        }
        return parsePackageJson(json);
    }

    private List<Dependency> parseComposer(Path projectPath) {
        Path manifestPath = resolveManifest(projectPath, "composer.lock", "composer.json");
        JsonObject json = readJson(manifestPath, "Composer");

        if ("composer.lock".equals(manifestPath.getFileName().toString())) {
            return parseComposerLock(json);
        }
        return parseComposerJson(json);
    }

    private List<Dependency> parsePackageLock(JsonObject json) {
        List<Dependency> dependencies = new ArrayList<>();

        JsonObject packages = objectValue(json, "packages");
        if (packages != null) {
            JsonObject rootPackage = objectValue(packages, "");
            if (rootPackage != null) {
                addPackageLockRootDependencies(
                        dependencies,
                        packages,
                        objectValue(rootPackage, "dependencies"),
                        "production");
                addPackageLockRootDependencies(
                        dependencies,
                        packages,
                        objectValue(rootPackage, "devDependencies"),
                        "dev");
                return dependencies;
            }

            for (Map.Entry<String, JsonElement> entry : packages.entrySet()) {
                String packagePath = entry.getKey();
                if (packagePath.isBlank() || !packagePath.contains("node_modules/") || !entry.getValue().isJsonObject()) {
                    continue;
                }

                JsonObject packageObject = entry.getValue().getAsJsonObject();
                String version = stringValue(packageObject, "version");
                if (isBlank(version)) {
                    continue;
                }

                dependencies.add(new Dependency(
                        packageNameFromNodeModulesPath(packagePath),
                        version,
                        ProjectType.NPM,
                        booleanValue(packageObject, "dev") ? "dev" : "production"));
            }
        }

        if (!dependencies.isEmpty()) {
            return dependencies;
        }

        JsonObject legacyDependencies = objectValue(json, "dependencies");
        if (legacyDependencies != null) {
            for (Map.Entry<String, JsonElement> entry : legacyDependencies.entrySet()) {
                if (!entry.getValue().isJsonObject()) {
                    continue;
                }
                JsonObject dependency = entry.getValue().getAsJsonObject();
                dependencies.add(new Dependency(
                        entry.getKey(),
                        stringValue(dependency, "version"),
                        ProjectType.NPM,
                        booleanValue(dependency, "dev") ? "dev" : "production"));
            }
        }

        return dependencies;
    }

    private void addPackageLockRootDependencies(
            List<Dependency> dependencies,
            JsonObject packages,
            JsonObject rootDependencies,
            String scope) {
        if (rootDependencies == null) {
            return;
        }

        for (Map.Entry<String, JsonElement> entry : rootDependencies.entrySet()) {
            String name = entry.getKey();
            String version = packageLockExactVersion(packages, name);
            dependencies.add(new Dependency(
                    name,
                    isBlank(version) ? jsonScalarValue(entry.getValue()) : version,
                    ProjectType.NPM,
                    scope));
        }
    }

    private String packageLockExactVersion(JsonObject packages, String name) {
        JsonObject packageObject = objectValue(packages, "node_modules/" + name);
        if (packageObject == null) {
            return null;
        }
        return stringValue(packageObject, "version");
    }

    private List<Dependency> parsePackageJson(JsonObject json) {
        List<Dependency> dependencies = new ArrayList<>();
        addJsonObjectDependencies(dependencies, json, "dependencies", ProjectType.NPM, "production");
        addJsonObjectDependencies(dependencies, json, "devDependencies", ProjectType.NPM, "dev");
        return dependencies;
    }

    private List<Dependency> parseComposerLock(JsonObject json) {
        List<Dependency> dependencies = new ArrayList<>();
        addComposerLockDependencies(dependencies, json, "packages", "production");
        addComposerLockDependencies(dependencies, json, "packages-dev", "dev");
        return dependencies;
    }

    private List<Dependency> parseComposerJson(JsonObject json) {
        List<Dependency> dependencies = new ArrayList<>();
        addJsonObjectDependencies(dependencies, json, "require", ProjectType.COMPOSER, "production");
        addJsonObjectDependencies(dependencies, json, "require-dev", ProjectType.COMPOSER, "dev");
        return dependencies;
    }

    private void addJsonObjectDependencies(
            List<Dependency> dependencies,
            JsonObject json,
            String key,
            ProjectType projectType,
            String scope) {
        JsonObject dependencyObject = objectValue(json, key);
        if (dependencyObject == null) {
            return;
        }

        for (Map.Entry<String, JsonElement> entry : dependencyObject.entrySet()) {
            dependencies.add(new Dependency(entry.getKey(), jsonScalarValue(entry.getValue()), projectType, scope));
        }
    }

    private void addComposerLockDependencies(List<Dependency> dependencies, JsonObject json, String key, String scope) {
        JsonArray packageArray = arrayValue(json, key);
        if (packageArray == null) {
            return;
        }

        for (JsonElement element : packageArray) {
            if (!element.isJsonObject()) {
                continue;
            }

            JsonObject packageObject = element.getAsJsonObject();
            String name = stringValue(packageObject, "name");
            String version = stringValue(packageObject, "version");
            if (!isBlank(name)) {
                dependencies.add(new Dependency(name, version, ProjectType.COMPOSER, scope));
            }
        }
    }

    private Path resolveExistingPath(String projectPath) {
        if (projectPath == null || projectPath.isBlank()) {
            throw new IllegalArgumentException("Project path must not be blank");
        }

        Path path = Paths.get(projectPath);
        if (!Files.exists(path)) {
            throw new IllegalArgumentException("Project path does not exist: " + projectPath);
        }
        return path;
    }

    private Path resolveManifest(Path projectPath, String... fileNames) {
        if (Files.isRegularFile(projectPath)) {
            return projectPath;
        }

        for (String fileName : fileNames) {
            Path manifest = projectPath.resolve(fileName);
            if (Files.exists(manifest)) {
                return manifest;
            }
        }

        throw new IllegalArgumentException("Could not find manifest in path: " + projectPath);
    }

    private DocumentBuilderFactory secureDocumentBuilderFactory() throws ParserConfigurationException {
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        factory.setFeature("http://xml.org/sax/features/external-general-entities", false);
        factory.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
        factory.setExpandEntityReferences(false);
        factory.setXIncludeAware(false);
        return factory;
    }

    private ErrorHandler silentErrorHandler() {
        return new ErrorHandler() {
            @Override
            public void warning(SAXParseException exception) throws SAXException {
                throw exception;
            }

            @Override
            public void error(SAXParseException exception) throws SAXException {
                throw exception;
            }

            @Override
            public void fatalError(SAXParseException exception) throws SAXException {
                throw exception;
            }
        };
    }

    private JsonObject readJson(Path jsonPath, String projectLabel) {
        try (Reader reader = Files.newBufferedReader(jsonPath, StandardCharsets.UTF_8)) {
            JsonElement element = JsonParser.parseReader(reader);
            if (!element.isJsonObject()) {
                throw new JsonParseException("Root JSON value must be an object");
            }
            return element.getAsJsonObject();
        } catch (IOException | JsonParseException | IllegalStateException exception) {
            throw new RuntimeException("Failed to parse " + projectLabel + " project at " + jsonPath, exception);
        }
    }

    private String childText(Element element, String tagName) {
        NodeList nodes = element.getElementsByTagName(tagName);
        if (nodes.getLength() == 0) {
            return null;
        }
        return nodes.item(0).getTextContent().trim();
    }

    private Element firstDirectChild(Element parent, String tagName) {
        List<Element> children = directChildren(parent, tagName);
        if (children.isEmpty()) {
            return null;
        }
        return children.get(0);
    }

    private List<Element> directChildren(Element parent, String tagName) {
        if (parent == null) {
            return List.of();
        }

        List<Element> children = new ArrayList<>();
        NodeList nodes = parent.getChildNodes();
        for (int i = 0; i < nodes.getLength(); i++) {
            Node node = nodes.item(i);
            if (node instanceof Element child && tagName.equals(child.getTagName())) {
                children.add(child);
            }
        }
        return children;
    }

    private JsonObject objectValue(JsonObject json, String key) {
        JsonElement element = json.get(key);
        if (element == null || !element.isJsonObject()) {
            return null;
        }
        return element.getAsJsonObject();
    }

    private JsonArray arrayValue(JsonObject json, String key) {
        JsonElement element = json.get(key);
        if (element == null || !element.isJsonArray()) {
            return null;
        }
        return element.getAsJsonArray();
    }

    private String stringValue(JsonObject json, String key) {
        JsonElement element = json.get(key);
        if (element == null || element.isJsonNull()) {
            return null;
        }
        return jsonScalarValue(element);
    }

    private String jsonScalarValue(JsonElement element) {
        if (element == null || element.isJsonNull()) {
            return null;
        }
        return element.getAsString();
    }

    private boolean booleanValue(JsonObject json, String key) {
        JsonElement element = json.get(key);
        return element != null && !element.isJsonNull() && element.getAsBoolean();
    }

    private String packageNameFromNodeModulesPath(String packagePath) {
        String marker = "node_modules/";
        return packagePath.substring(packagePath.lastIndexOf(marker) + marker.length());
    }

    private boolean isBlank(String value) {
        return value == null || value.isBlank();
    }
}
