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
import java.nio.file.Files

/**
 * Multipaz still ships its deprecated `DeviceResponseParser`; `DeviceResponse` is the only entry
 * point this module may use. The scan is textual on purpose: it also catches the fully
 * qualified name, which an import rule would not.
 */
class NoDeprecatedParserTest {
    private val forbidden = "DeviceResponseParser"

    private val mainSources = File("src/main")

    private fun offendingFiles(root: File): List<String> =
        root
            .walkTopDown()
            .filter { it.isFile && it.extension in setOf("kt", "java") }
            .filter { forbidden in it.readText() }
            .map { it.relativeTo(root).invariantSeparatorsPath }
            .toList()

    @Test
    fun `the main sources never mention the deprecated DeviceResponseParser`() {
        assertThat(mainSources).isDirectory()

        assertThat(offendingFiles(mainSources)).isEmpty()
    }

    @Test
    fun `the scan sees a file that does mention it, so it is not vacuous`() {
        val scratch = Files.createTempDirectory("no-parser-scan").toFile()
        try {
            File(scratch, "Offender.kt").writeText("val p = org.multipaz.mdoc.response.$forbidden::class")
            File(scratch, "Clean.kt").writeText("val p = 1")

            assertThat(offendingFiles(scratch)).containsExactly("Offender.kt")
        } finally {
            scratch.deleteRecursively()
        }
    }
}
