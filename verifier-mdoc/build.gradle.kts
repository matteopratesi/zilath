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
    // The JVM artifact of Multipaz, not its multiplatform root: Maven consumers read only the POM,
    // and the root's POM neither depends on the JVM jar nor leaves out Android-only libraries.
    // multipaz-jvm declares a ktor HTTP client (compile and runtime) and Google's key attestation
    // library (runtime, published on Google Maven only, bringing androidx.annotation). mdoc
    // verification uses none of them. Excluded on the dependency, the exclusions are written into
    // the published POM and module metadata, so consumers need Maven Central only, and
    // checkPublishedRuntimeClasspath fails the build if any of them comes back.
    implementation(libs.multipaz.jvm) {
        exclude(group = "io.ktor")
        exclude(group = "com.android.keyattestation")
        exclude(group = "androidx.annotation")
    }
    // multipaz-jvm asks for kotlinx-coroutines-core-jvm 1.10.2 and kotlinx-serialization-json-jvm
    // 1.9.0. Declaring the same JVM artifacts directly puts Zilath's versions one level closer, so
    // Maven's nearest-wins resolution picks them whatever the declaration order.
    implementation(libs.kotlinx.coroutines.core.jvm)
    implementation(libs.kotlinx.serialization.json.jvm)
    // For the flow with this verifier behind it: a test there would put Multipaz on the test
    // classpath of a module that does not have it.
    testImplementation(project(":verifier-openid4vp"))
    testImplementation(libs.junit.jupiter)
    testImplementation(libs.assertj.core)
    testImplementation(libs.bcpkix)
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
