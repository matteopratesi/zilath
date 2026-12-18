/*
 * Copyright (C) 2026 Matteo Pratesi
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as published
 * by the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU Affero General Public License for more details.
 *
 * You should have received a copy of the GNU Affero General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */
package dev.zilath.verifier.mdoc

import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test
import java.io.File
import java.util.jar.JarFile

/**
 * The tests run on the classpath a consumer of the published module gets: the exclusions written
 * on the Multipaz dependency hold, so the HTTP client and the Android libraries it declares are
 * absent. If they came back, the tests would no longer prove that verification works without them.
 */
class DependencyBoundaryTest {
    private val forbiddenPrefixes = listOf("io/ktor/", "com/android/keyattestation/", "androidx/annotation/")

    private fun classpathEntries(): List<File> =
        System
            .getProperty("java.class.path")
            .split(File.pathSeparator)
            .filter { it.isNotBlank() }
            .map(::File)
            .filter { it.exists() }

    private fun entryNames(entry: File): Sequence<String> =
        if (entry.isDirectory) {
            entry.walkTopDown().filter { it.isFile }.map { it.relativeTo(entry).invariantSeparatorsPath }
        } else {
            JarFile(entry)
                .use { jar ->
                    jar
                        .entries()
                        .asSequence()
                        .map { it.name }
                        .toList()
                }.asSequence()
        }

    @Test
    fun `the test classpath carries no ktor, no key attestation and no androidx annotation classes`() {
        val offending =
            classpathEntries().flatMap { entry ->
                entryNames(entry)
                    .filter { name -> forbiddenPrefixes.any(name::startsWith) }
                    .map { "${entry.name}: $it" }
            }

        assertThat(offending).isEmpty()
    }

    @Test
    fun `Multipaz itself is on the classpath, so the check above is not vacuous`() {
        val multipaz =
            classpathEntries().filter { entry -> entryNames(entry).any { it == "org/multipaz/cbor/Cbor.class" } }

        assertThat(multipaz).isNotEmpty()
    }
}
