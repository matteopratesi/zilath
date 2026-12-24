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
import java.io.StringReader
import kotlin.math.abs
import kotlin.math.floor

/*
 * What a parsed JSON object no longer says, or says in a way the policies cannot compare.
 */

/** The claims in which a superior writes what binds the entities below it. */
private val DIRECTIVE_CLAIMS = setOf("metadata", "metadata_policy", "constraints")

/**
 * Fails when [payload], a JSON object, writes a member name twice in one object anywhere
 * inside one of [DIRECTIVE_CLAIMS]: the parser keeps the last one, so what the first
 * restricted would be dropped without a word (OID-FED 1.0 §6.1.2 forbids it in
 * `metadata_policy`). Names are compared as they read once unescaped.
 *
 * Read with the reader Nimbus parses the payload with, so both see the same members.
 */
internal fun requireNoRepeatedNames(payload: String) {
    val reader = JsonReader(StringReader(payload)).apply { strictness = Strictness.LENIENT }
    reader.beginObject()
    while (reader.hasNext()) {
        if (reader.nextName() in DIRECTIVE_CLAIMS) requireUniqueNamesInValue(reader) else reader.skipValue()
    }
}

/** Reads the value [reader] is at, without recursion: a document may nest as deep as it likes. */
private fun requireUniqueNamesInValue(reader: JsonReader) {
    // One entry for each object or array open, the names seen so far for an object.
    val open = ArrayDeque<MutableSet<String>>()
    do {
        when (reader.peek()) {
            JsonToken.BEGIN_OBJECT -> reader.beginObject().also { open.addLast(mutableSetOf()) }
            JsonToken.BEGIN_ARRAY -> reader.beginArray().also { open.addLast(mutableSetOf()) }
            JsonToken.END_OBJECT -> reader.endObject().also { open.removeLast() }
            JsonToken.END_ARRAY -> reader.endArray().also { open.removeLast() }
            JsonToken.NAME ->
                if (!open.last().add(reader.nextName())) {
                    trustFail("a subordinate statement repeats a member name in its metadata or constraints")
                }
            else -> reader.skipValue()
        }
    } while (open.isNotEmpty())
}

/**
 * [value] with every number that has no fractional part, and no more than 2^53 in absolute
 * value, as a `Long`. JSON has one number type, and 1, 1.0 and 1e0 are the same number: the
 * parser makes a `Long` of the first and a `Double` of the others, which do not compare equal.
 */
internal fun withWholeNumbers(value: Any?): Any? =
    when (value) {
        is Double -> if (abs(value) <= MAX_EXACT_INTEGER && floor(value) == value) value.toLong() else value
        is List<*> -> value.map(::withWholeNumbers)
        is Map<*, *> -> value.mapValues { (_, member) -> withWholeNumbers(member) }
        else -> value
    }

/** 2^53: up to here a `Double` holds every integer. */
private const val MAX_EXACT_INTEGER = 9_007_199_254_740_992.0
