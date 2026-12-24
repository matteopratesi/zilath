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
package dev.zilath.verifier.trust

import com.nimbusds.jose.shaded.gson.Strictness
import com.nimbusds.jose.shaded.gson.stream.JsonReader
import com.nimbusds.jose.shaded.gson.stream.JsonToken
import org.assertj.core.api.Assertions.assertThat
import org.assertj.core.api.Assertions.assertThatThrownBy
import org.junit.jupiter.api.Test
import java.io.File
import java.io.StringReader
import java.time.Duration
import kotlin.random.Random

/** The search for a repeated name in the directives of a payload that has already been parsed. */
class RepeatedNamesTest {
    private fun assertRefused(payload: String) =
        assertThatThrownBy { requireNoRepeatedNames(payload) }
            .describedAs(payload.take(200))
            .isInstanceOf(TrustFailure::class.java)
            .hasMessage("a subordinate statement repeats a member name in its metadata or constraints")

    private fun assertAccepted(payload: String) =
        assertThat(runCatching { requireNoRepeatedNames(payload) }.exceptionOrNull())
            .describedAs(payload.take(200))
            .isNull()

    @Test
    fun `names are compared as they read once unescaped`() {
        listOf(
            """{"metadata":{"a":1,"\u0061":2}}""",
            """{"metadata":{"a/b":1,"a\/b":2}}""",
            """{"metadata":{"\n":1,"\u000A":2}}""",
            """{"metadata":{"\"\\\b\f\r\t":1,"\u0022\u005c\u0008\u000C\u000d\u0009":2}}""",
            "{\"metadata\":{\"\uD83D\uDE00\":1,\"\\ud83d\\uDE00\":2}}",
            """{"met\u0061data":{"a":1,"a":2}}""",
            """{"metadata":{},"metadata":{"a":1,"a":2}}""",
            """{"constraints":null,"metadata_policy":[[{"a":{},"a":[]}]]}""",
        ).forEach(::assertRefused)
    }

    @Test
    fun `braces, quotes and backslashes inside strings are text`() {
        assertAccepted("""{"metadata":{"a":"}\",\"a\":1,{[","b":"\\","c":"\\\"","}":1,"{":2}}""")
        assertRefused("""{"metadata":{"a":"}","b":"\\","a":1}}""")
        assertRefused("""{"x":"\"metadata\":{","metadata":{"a":"]","a":2}}""")
    }

    @Test
    fun `a name repeated in sibling objects or across an array is allowed, within one object not`() {
        assertAccepted("""{"metadata":{"a":{"x":1},"b":{"x":1},"c":[{"x":1},{"x":1},"x","x"],"x":{"x":{}}}}""")
        assertAccepted("""{"a":1,"a":2,"other":{"b":1,"b":2}}""")
        assertRefused("""{"metadata":{"c":[{"x":1},{"y":1,"y":2}]}}""")
    }

    @Test
    fun `the white space, literals and byte order mark of a parsed payload are followed`() {
        val spaced = """{ "metadata" : { "a" : [ -1.5e+3 , 2E-2 , true , false , null ] , "b" : { } } }"""
        assertAccepted("\uFEFF \t\r\n$spaced \n")
    }

    @Test
    fun `text that cannot be followed is refused, not looped on`() {
        listOf(
            "",
            " ",
            "[]",
            "{",
            "{\"a",
            "{\"a\"",
            "{\"a\":",
            "{\"a\":1",
            "{\"a\" 1}",
            "{\"a\":1]",
            "{\"a\":[}",
            "{'a':1}",
            "{a:1}",
            "{\"a\":1 /* */}",
            "{\"a\":1}}",
            "{\"a\":1}x",
            "{\"\\x\":1}",
            "{\"\\u12\":1}",
            "{\"\\u12g4\":1}",
            "{\"a\\",
            "{\"a\":\"b}",
        ).forEach { payload ->
            assertThatThrownBy { requireNoRepeatedNames(payload) }
                .describedAs(payload)
                .isInstanceOf(TrustFailure::class.java)
                .hasMessage("the payload of a subordinate statement cannot be read")
        }
    }

    @Test
    fun `a mebibyte is read in seconds, whatever it is made of`() {
        val size = 1 shl 20
        val manyNames = (0 until size / 12).joinToString(",", """{"metadata":{""", "}}") { "\"n$it\":1" }
        val oneString = """{"metadata":{"a":"""" + "\\\\".repeat(size / 2) + "\"}}"
        val oneName = """{"metadata":{"""" + "\\u0061".repeat(size / 6) + "\":1}}"
        val manyArrays = """{"metadata":[""" + "[],".repeat(size / 3) + "[]]}"
        listOf(manyNames, oneString, oneName, manyArrays).forEach { payload ->
            // A tenth of a second or so; time with the square of the length would be minutes.
            val started = System.nanoTime()
            assertAccepted(payload)
            assertThat(Duration.ofNanos(System.nanoTime() - started)).isLessThan(Duration.ofSeconds(5))
        }
    }

    @Test
    fun `nesting of any depth takes no stack`() {
        val depth = 100_000
        val objects = """{"metadata":""" + """{"a":""".repeat(depth) + "1" + "}".repeat(depth) + "}"
        val arrays = """{"metadata":""" + "[".repeat(depth) + """{"a":1,"a":2}""" + "]".repeat(depth) + "}"
        assertAccepted(objects)
        assertRefused(arrays)
    }

    @Test
    fun `generated documents are answered as written and as Nimbus's reader reads them`() {
        val random = Random(SEED)
        var refused = 0
        repeat(DOCUMENTS) {
            val document = Generator(random)
            val payload = document.payload()
            assertThat(readerFindsRepeatedName(payload)).describedAs(payload).isEqualTo(document.hasDuplicate)
            if (document.hasDuplicate) {
                refused++
                assertRefused(payload)
            } else {
                assertAccepted(payload)
            }
        }
        assertThat(refused).isBetween(DOCUMENTS / 5, DOCUMENTS * 4 / 5)
    }

    @Test
    fun `no class of this module uses what Nimbus does not export`() {
        val classes =
            File(
                TrustAnchorConfig::class.java.protectionDomain.codeSource.location
                    .toURI(),
            )
        val compiled = classes.walk().filter { it.extension == "class" }.toList()
        assertThat(compiled).isNotEmpty()
        assertThat(compiled.filter { "com/nimbusds/jose/shaded" in it.readText(Charsets.ISO_8859_1) }).isEmpty()
    }

    /** One random document, which says whether it repeats a name inside a directive. */
    private class Generator(
        private val random: Random,
    ) {
        var hasDuplicate = false
            private set

        /** The directives among other members, one of which may repeat names freely. */
        fun payload(): String {
            val members =
                listOf("metadata", "metadata_policy", "constraints", "other")
                    .filter { random.nextBoolean() }
                    .joinToString(",") { "${written(it)}:${value(0, isDirective = it != "other")}" }
            return "{$members}"
        }

        private fun value(
            depth: Int,
            isDirective: Boolean,
        ): String =
            when (if (depth < MAX_DEPTH) random.nextInt(4) else 2 + random.nextInt(2)) {
                0 -> objectValue(depth, isDirective)
                1 -> List(random.nextInt(4)) { value(depth + 1, isDirective) }.joinToString(",", "[", "]")
                2 -> written(List(random.nextInt(4)) { ALPHABET.random(random) }.joinToString(""))
                else -> listOf("1", "-2.5e3", "true", "false", "null").random(random)
            }

        private fun objectValue(
            depth: Int,
            isDirective: Boolean,
        ): String {
            val names = NAMES.shuffled(random).take(random.nextInt(4)).toMutableList()
            if (names.isNotEmpty() && random.nextInt(PLANT_ONE_IN) == 0) {
                names.add(random.nextInt(names.size + 1), names.random(random))
                if (isDirective) hasDuplicate = true
            }
            return names.joinToString(",", "{", "}") { "${written(it)} : ${value(depth + 1, isDirective)}" }
        }

        /** [text] as a JSON string, each character escaped or not, in one of the ways it can be. */
        private fun written(text: String): String = text.map(::written).joinToString("", "\"", "\"")

        private fun written(character: Char): String {
            val hex = "\\u" + character.code.toString(16).padStart(4, '0')
            return when {
                random.nextInt(3) == 0 -> hex
                character == '"' || character == '\\' -> "\\$character"
                character == '/' && random.nextBoolean() -> "\\/"
                character < ' ' -> hex
                else -> character.toString()
            }
        }
    }

    /** The same question asked of the reader Nimbus parses with. */
    private fun readerFindsRepeatedName(payload: String): Boolean {
        val reader = JsonReader(StringReader(payload)).apply { strictness = Strictness.STRICT }
        var repeated = false
        reader.beginObject()
        while (reader.hasNext()) {
            if (reader.nextName() == "other") reader.skipValue() else repeated = readValue(reader) || repeated
        }
        return repeated
    }

    private fun readValue(reader: JsonReader): Boolean {
        var repeated = false
        when (reader.peek()) {
            JsonToken.BEGIN_OBJECT -> {
                val names = mutableSetOf<String>()
                reader.beginObject()
                while (reader.hasNext()) {
                    repeated = !names.add(reader.nextName()) || repeated
                    repeated = readValue(reader) || repeated
                }
                reader.endObject()
            }
            JsonToken.BEGIN_ARRAY -> {
                reader.beginArray()
                while (reader.hasNext()) repeated = readValue(reader) || repeated
                reader.endArray()
            }
            else -> reader.skipValue()
        }
        return repeated
    }

    private companion object {
        const val SEED = 20_261_224
        const val DOCUMENTS = 3000
        const val MAX_DEPTH = 4
        const val PLANT_ONE_IN = 2
        const val ALPHABET = "ab\"\\/{}[]:, \né\uD83D\uDE00"
        val NAMES = listOf("a", "b", "a/b", "\"", "\\", "{", "}:", "é", "\uD83D\uDE00", "\n", "", "metadata")
    }
}
