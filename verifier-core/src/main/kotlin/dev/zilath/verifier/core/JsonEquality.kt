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
import kotlinx.serialization.json.JsonPrimitive
import java.math.BigDecimal

/**
 * Equality in type and value, as §6.3 asks: true is not "true" and 1 is not "1", while two
 * numbers are equal however they are written, 18 and 18.0, 100 and 1E2.
 */
internal fun equalsInJson(
    value: JsonPrimitive,
    element: JsonElement,
): Boolean {
    if (value == element) return true
    val number = numberOf(value)
    val other = (element as? JsonPrimitive)?.let(::numberOf)
    return number != null && other != null && number.compareTo(other) == 0
}

/** The number [primitive] is, or null: for a string, a boolean, a null and an absurd exponent. */
private fun numberOf(primitive: JsonPrimitive): BigDecimal? =
    primitive.takeUnless { it.isString }?.content?.toBigDecimalOrNull()
