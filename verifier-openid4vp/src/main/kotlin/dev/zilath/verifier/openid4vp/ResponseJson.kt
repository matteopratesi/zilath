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
package dev.zilath.verifier.openid4vp

import dev.zilath.verifier.core.RejectionReason
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonElement

/*
 * Parsing the JSON of a wallet response: what is checked before a tree is built from it.
 */

/** [text] as JSON, or null when it is not. An Error is not caught: it says nothing about the text. */
internal fun jsonOrNull(text: String): JsonElement? =
    try {
        Json.parseToJsonElement(text)
    } catch (ignored: Exception) {
        null
    }

/**
 * Refuses a JSON text with more than [MAX_RESPONSE_JSON_DEPTH] arrays and objects open at once,
 * or more than [MAX_RESPONSE_JSON_STRUCTURE] of the characters `{}[]:,` outside its strings,
 * before any tree is built from it: within the size limit of a response, a text made of
 * structure alone costs many times its length in memory.
 *
 * No genuine response comes near either bound. A request has one credential query answered by
 * one presentation, which is a string however much it discloses: a response is three levels
 * deep, with a handful of members. A text that is not JSON is counted the same way; a bare
 * compact presentation has none of these characters.
 */
internal fun checkResponseJsonShape(text: String) {
    var depth = 0
    var structural = 0
    var inString = false
    var escaped = false
    for (c in text) {
        when {
            escaped -> escaped = false
            inString && c == '\\' -> escaped = true
            c == '"' -> inString = !inString
            inString -> Unit
            c in "{}[]:," -> {
                structural++
                if (c == '{' || c == '[') depth++
                if (c == '}' || c == ']') depth--
                if (depth > MAX_RESPONSE_JSON_DEPTH || structural > MAX_RESPONSE_JSON_STRUCTURE) {
                    flowReject(RejectionReason.MALFORMED, "wallet response JSON is too deep or has too many elements")
                }
            }
        }
    }
}

private const val MAX_RESPONSE_JSON_DEPTH = 8

private const val MAX_RESPONSE_JSON_STRUCTURE = 512
