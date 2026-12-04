pluginManagement {
    repositories {
        gradlePluginPortal()
        mavenCentral()
    }
}

dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        mavenCentral()
    }
}

plugins {
    id("org.gradle.toolchains.foojay-resolver-convention") version "1.0.0"
}

// The suite's own classes, compiled from the open-suite checkout, are a
// compile-only dependency: at run time the suite's class loader provides them.
val openSuiteDir = "/tmp/open-suite"

rootProject.name = "opensuite-mcp"
