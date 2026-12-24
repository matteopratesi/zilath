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

/*
 * What a parsed JSON object no longer says: that a name was written twice.
 */

/**
 * Fails when [payload], a JSON object, writes a member name twice in one object anywhere
 * inside one of [DIRECTIVE_CLAIMS]: the parser keeps the last one, so what the first
 * restricted would be dropped without a word (OID-FED 1.0 §6.1.2 forbids it in
 * `metadata_policy`). Names are compared as they read once unescaped.
 *
 * [payload] must be text Nimbus has already parsed: this finds the names in it and does not
 * check that it is JSON. Text it cannot follow fails too.
 */
internal fun requireNoRepeatedNames(payload: String) = NameScan(payload).run()

/** The claims in which a superior writes what binds the entities below it. */
private val DIRECTIVE_CLAIMS = setOf("metadata", "metadata_policy", "constraints")

/** One pass over [text], without recursion: a document may nest as deep as it likes. */
private class NameScan(
    private val text: String,
) {
    /** An object or array still open. [names] are those seen in an object that is looked at. */
    private class Open(
        val closedBy: Char,
        val names: MutableSet<String>?,
    )

    private val open = ArrayDeque<Open>()

    // The parser skips a byte order mark.
    private var at = if (text.startsWith(BYTE_ORDER_MARK)) 1 else 0

    /** Whether the top-level member being read is one of [DIRECTIVE_CLAIMS]. */
    private var isInDirective = false

    fun run() {
        if (next() != '{') cannotFollow()
        enter('}')
        while (open.isNotEmpty()) step(next())
        while (at < text.length) {
            if (text[at++] !in WHITESPACE) cannotFollow()
        }
    }

    private fun step(character: Char) {
        when (character) {
            '{' -> enter('}')
            '[' -> open.addLast(Open(']', null))
            '}', ']' -> if (open.removeLast().closedBy != character) cannotFollow()
            ',' -> if (open.last().closedBy == '}') name()
            '"' -> string()
            // A number or a literal, of which nothing matters here.
            else -> if (character !in LITERALS) cannotFollow()
        }
    }

    private fun enter(closedBy: Char) {
        open.addLast(Open(closedBy, if (isInDirective) mutableSetOf() else null))
        name()
    }

    /** The name an object goes on with, and its colon; nothing when the object ends here. */
    private fun name() {
        val first = next()
        if (first == '}') {
            at--
            return
        }
        if (first != '"') cannotFollow()
        val name = string()
        if (next() != ':') cannotFollow()
        if (open.size == 1) {
            isInDirective = name in DIRECTIVE_CLAIMS
        } else if (open.last().names?.add(name) == false) {
            trustFail("a subordinate statement repeats a member name in its metadata or constraints")
        }
    }

    /** The next character that is not white space. */
    private fun next(): Char {
        while (at < text.length && text[at] in WHITESPACE) at++
        return character()
    }

    private fun character(): Char = if (at < text.length) text[at++] else cannotFollow()

    /** The string whose opening quote has just been read, unescaped. */
    private fun string(): String {
        val value = StringBuilder()
        var character = character()
        while (character != '"') {
            value.append(if (character == '\\') escaped() else character)
            character = character()
        }
        return value.toString()
    }

    private fun escaped(): Char =
        when (val letter = character()) {
            '"', '\\', '/' -> letter
            'b' -> '\b'
            'f' -> '\u000C'
            'n' -> '\n'
            'r' -> '\r'
            't' -> '\t'
            'u' -> codeUnit()
            else -> cannotFollow()
        }

    /** The four hexadecimal digits of a `\u` escape, one UTF-16 code unit. */
    private fun codeUnit(): Char {
        var value = 0
        repeat(HEX_DIGITS) {
            val digit = HEX.indexOf(character().lowercaseChar())
            if (digit < 0) cannotFollow()
            value = value * HEX.length + digit
        }
        return value.toChar()
    }

    private fun cannotFollow(): Nothing = trustFail("the payload of a subordinate statement cannot be read")

    private companion object {
        const val BYTE_ORDER_MARK = "\uFEFF"
        const val WHITESPACE = " \t\r\n"

        /** Every character a number, `true`, `false` or `null` is written with. */
        const val LITERALS = "0123456789+-.eEtrufalsn"
        const val HEX = "0123456789abcdef"
        const val HEX_DIGITS = 4
    }
}
