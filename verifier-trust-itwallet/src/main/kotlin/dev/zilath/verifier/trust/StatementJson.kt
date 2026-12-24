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

import kotlin.math.abs
import kotlin.math.floor

/*
 * What a parsed JSON object says in a way the policies cannot compare.
 */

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
