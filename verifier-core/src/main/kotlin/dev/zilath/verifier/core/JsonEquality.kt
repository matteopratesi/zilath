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
package dev.zilath.verifier.core

import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull

/**
 * Equality in type and value, as §6.3 asks: true is not "true" and 1 is not "1", while two
 * numbers are equal however they are written, 18 and 18.0, 100 and 1E2.
 *
 * A number written in more than [MAX_NUMBER_LENGTH] characters equals only the same text:
 * reading a number takes time with the square of its digits.
 */
internal fun equalsInJson(
    value: JsonPrimitive,
    element: JsonElement,
): Boolean {
    if (value == element) return true
    val other = element as? JsonPrimitive
    return other != null && mayBeRead(value) && mayBeRead(other) && areSameNumber(value.content, other.content)
}

/** Whether the two texts are numbers, and the same one; false for an absurd exponent. */
private fun areSameNumber(
    first: String,
    second: String,
): Boolean {
    val number = first.toBigDecimalOrNull()
    val other = second.toBigDecimalOrNull()
    return number != null && other != null && number.compareTo(other) == 0
}

/** Whether [primitive] is worth reading as a number: no string, boolean or null is one. */
private fun mayBeRead(primitive: JsonPrimitive): Boolean =
    !primitive.isString &&
        primitive !is JsonNull &&
        primitive.booleanOrNull == null &&
        primitive.content.length <= MAX_NUMBER_LENGTH

private const val MAX_NUMBER_LENGTH = 1000
