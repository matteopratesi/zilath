plugins {
    alias(libs.plugins.kotlin.jvm)
    alias(libs.plugins.kotlin.spring)
    alias(libs.plugins.ktlint)
    alias(libs.plugins.detekt)
}

kotlin {
    jvmToolchain(21)
}

dependencies {
    api(project(":verifier-openid4vp"))
    implementation(libs.spring.boot.starter.web)
    // Spring needs kotlin-reflect to bind constructor-based @ConfigurationProperties in Kotlin.
    runtimeOnly(libs.kotlin.reflect)
    testImplementation(libs.spring.boot.starter.test)
    testImplementation(libs.spring.boot.starter.webmvc.test)
    // Spring Security itself, not Spring Boot's security auto-configuration: the README's chain
    // is tested alone, and the other tests keep an unsecured application.
    testImplementation(libs.spring.security.config)
    testImplementation(libs.spring.security.web)
    testImplementation(libs.junit.jupiter)
    testImplementation(libs.assertj.core)
    testRuntimeOnly(libs.junit.platform.launcher)

    // Spring Boot 4.1.4 manages Jackson 3.1.9, whose jackson-core has an advisory fixed in 3.1.10.
    // These constraints raise it for whoever resolves the starter through Gradle; they can go with
    // a Spring Boot that manages a fixed version.
    constraints {
        implementation(libs.jackson.core) {
            because("3.1.9 has GHSA-qfgh-52x5-cx93")
        }
        implementation(libs.jackson.databind) {
            because("kept with jackson-core, whose 3.1.9 has GHSA-qfgh-52x5-cx93")
        }
    }
}

tasks.test {
    useJUnitPlatform()
}
