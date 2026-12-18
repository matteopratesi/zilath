plugins {
    alias(libs.plugins.kotlin.jvm)
    alias(libs.plugins.ktlint)
    alias(libs.plugins.detekt)
    jacoco
}

kotlin {
    jvmToolchain(21)
}

dependencies {
    api(project(":verifier-core"))
    // Multipaz declares a ktor HTTP client (compile and runtime) and Google's key attestation
    // library (runtime, published on Google Maven only, bringing androidx.annotation). mdoc
    // verification uses none of them. Excluded on the dependency, the exclusions are written into
    // the published POM and module metadata, so consumers need Maven Central only, and
    // checkPublishedRuntimeClasspath fails the build if any of them comes back.
    implementation(libs.multipaz) {
        exclude(group = "io.ktor")
        exclude(group = "com.android.keyattestation")
        exclude(group = "androidx.annotation")
    }
    // Declared directly so that Maven's nearest-wins resolution picks Zilath's versions rather
    // than the older ones Multipaz asks for.
    implementation(libs.kotlinx.coroutines.core)
    implementation(libs.kotlinx.serialization.json)
    testImplementation(libs.junit.jupiter)
    testImplementation(libs.assertj.core)
    testRuntimeOnly(libs.junit.platform.launcher)
}

tasks.test {
    useJUnitPlatform()
    finalizedBy(tasks.jacocoTestReport)
}

// Line coverage of this module must stay >= 90%, as in verifier-core: it decides whether a
// credential is accepted.
tasks.jacocoTestCoverageVerification {
    dependsOn(tasks.test)
    violationRules {
        rule {
            limit {
                counter = "LINE"
                minimum = "0.90".toBigDecimal()
            }
        }
    }
}

tasks.check {
    dependsOn(tasks.jacocoTestCoverageVerification)
}
