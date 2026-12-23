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

import dev.zilath.verifier.core.RejectionReason

/**
 * The most arrays, maps and tags open one inside another, counted through the embedded CBOR.
 * A response of ISO/IEC 18013-5 takes about ten of them to reach the Mobile Security Object's
 * members and an element, and an element as deep as the driving privileges of a licence about
 * twelve: the rest is margin.
 */
internal const val MAX_CBOR_NESTING = 32

/**
 * The most labels of a COSE header, protected or unprotected, and of the device key, a COSE_Key.
 * A header of ISO/IEC 18013-5 has two or three and an EC key four to six, and the library keeps
 * them in a hash map whose cost, for labels chosen to collide, grows with the square of their
 * number. No other map is bounded: a Mobile Security Object holds a digest under an integer for
 * every element.
 */
internal const val MAX_COSE_LABELS = 32

/**
 * Refuses, before anything is decoded, the shapes of CBOR that cost a decoder far more than
 * their size: a map key that is an array, a map or a tag, which is hashed through all it holds;
 * nesting deeper than [MAX_CBOR_NESTING], whose every level is copied again when the item is
 * encoded; and a COSE header or key with more than [MAX_COSE_LABELS] labels. No key of
 * ISO/IEC 18013-5 or of COSE is an array, a map or a tag.
 *
 * It looks where the engine will decode: the bytes given, and the byte strings that carry
 * CBOR, which are those under tag 24 and, in a COSE structure, the protected header and the
 * payload. It builds nothing, reads each byte once, and its recursion is bounded by the
 * nesting it accepts. Bytes that are not CBOR are not its to judge: it stops there, and the
 * decoder, which accepts no more than this reader follows, refuses them.
 *
 * @throws MdocRejection for those three shapes, and for nothing else whatever the bytes.
 */
internal fun checkCborShape(bytes: ByteArray) {
    CborShape(bytes).item(0, bytes.size, 0, Role.PLAIN)
}

/** What the place of an item says about the byte strings in it. */
private enum class Role {
    PLAIN,

    /** A byte string here holds CBOR. */
    EMBEDDED,

    /**
     * An array here is a COSE structure: its first item holds the protected header, its second
     * is the unprotected header and its third holds CBOR.
     */
    COSE,

    /** A byte string here holds a COSE header. */
    PROTECTED_BYTES,

    /** A map here is a COSE header or a COSE_Key. */
    LABELLED,
}

/** The initial byte of an item and its argument; [next] is where what follows them starts. */
private class Head(
    val major: Int,
    val argument: Long,
    val indefinite: Boolean,
    val next: Int,
)

private class CborShape(
    private val bytes: ByteArray,
) {
    /**
     * Walks the item at [at], which ends before [end] and stands inside [depth] containers,
     * and returns the position after it; null where the bytes stop being CBOR.
     */
    fun item(
        at: Int,
        end: Int,
        depth: Int,
        role: Role,
    ): Int? {
        val head = headAt(at, end) ?: return null
        return when (head.major) {
            UNSIGNED, NEGATIVE, SIMPLE -> head.next.takeUnless { head.indefinite }
            BYTES, TEXT -> string(head, end, depth, role)
            ARRAY ->
                container(
                    head,
                    end,
                    depth,
                ) { position, index, inner -> element(position, end, inner, role, index) }
            MAP ->
                container(head, end, depth) { position, index, inner ->
                    if (role == Role.LABELLED && index == MAX_COSE_LABELS.toLong()) {
                        reject(RejectionReason.MALFORMED, MdocPhrases.TOO_MANY_LABELS)
                    }
                    entry(position, end, inner)
                }
            else -> tag(head, end, depth)
        }
    }

    private fun headAt(
        at: Int,
        end: Int,
    ): Head? {
        // Past the end, or cut short, or an additional information RFC 8949 reserves: no head.
        if (at >= end) return null
        val initial = bytes[at].toInt() and BYTE
        val major = initial shr MAJOR_SHIFT
        val additional = initial and ADDITIONAL
        val length = if (additional in ONE_BYTE..EIGHT_BYTES) 1 shl (additional - ONE_BYTE) else 0
        val next = at + 1 + length
        val reserved = additional > EIGHT_BYTES && additional < INDEFINITE
        return if (reserved || next > end) {
            null
        } else {
            Head(major, argumentOf(at, additional, next), additional == INDEFINITE, next)
        }
    }

    /** The argument of the head at [at]: its own [additional] bits, or the bytes up to [next]. */
    private fun argumentOf(
        at: Int,
        additional: Int,
        next: Int,
    ): Long {
        var argument = if (additional < ONE_BYTE) additional.toLong() else 0L
        for (position in at + 1 until next) {
            argument = (argument shl Byte.SIZE_BITS) or (bytes[position].toInt() and BYTE).toLong()
        }
        return argument
    }

    /** A string of indefinite length is walked as the container of its chunks it is read as. */
    private fun string(
        head: Head,
        end: Int,
        depth: Int,
        role: Role,
    ): Int? =
        when {
            head.indefinite ->
                container(head, end, depth) { position, _, inner -> item(position, end, inner, Role.PLAIN) }
            head.argument !in 0..(end - head.next).toLong() -> null
            else -> {
                val after = head.next + head.argument.toInt()
                // What the byte string holds is one item; whatever it is, the walk goes on after it.
                if (head.major == BYTES) {
                    if (role == Role.EMBEDDED) item(head.next, after, depth, Role.PLAIN)
                    if (role == Role.PROTECTED_BYTES) item(head.next, after, depth, Role.LABELLED)
                }
                after
            }
        }

    private fun tag(
        head: Head,
        end: Int,
        depth: Int,
    ): Int? {
        if (head.indefinite) return null
        val role = if (head.argument == EMBEDDED_CBOR_TAG) Role.EMBEDDED else Role.PLAIN
        return item(head.next, end, deeper(depth), role)
    }

    /** The items of an array, a map or a string of indefinite length, each walked by [walk]. */
    private fun container(
        head: Head,
        end: Int,
        depth: Int,
        walk: (position: Int, index: Long, inner: Int) -> Int?,
    ): Int? {
        val inner = deeper(depth)
        // Every item takes a byte at least: a longer count is not one of these bytes.
        if (!head.indefinite && head.argument !in 0..(end - head.next).toLong()) return null
        var position: Int? = head.next
        var index = 0L

        fun more(at: Int) = if (head.indefinite) at < end && bytes[at] != BREAK else index < head.argument
        while (position != null && more(position)) {
            position = walk(position, index, inner)
            index++
        }
        return when {
            position == null || !head.indefinite -> position
            position < end -> position + 1
            else -> null
        }
    }

    private fun element(
        position: Int,
        end: Int,
        depth: Int,
        role: Role,
        index: Long,
    ): Int? {
        val inside =
            when {
                role != Role.COSE -> Role.PLAIN
                index == PROTECTED_HEADER -> Role.PROTECTED_BYTES
                index == UNPROTECTED_HEADER -> Role.LABELLED
                index == PAYLOAD -> Role.EMBEDDED
                else -> Role.PLAIN
            }
        return item(position, end, depth, inside)
    }

    private fun entry(
        position: Int,
        end: Int,
        depth: Int,
    ): Int? {
        val key = headAt(position, end)
        if (key != null && key.major in ARRAY..TAG) reject(RejectionReason.MALFORMED, MdocPhrases.COMPOSITE_MAP_KEY)
        val value = key?.let { item(position, end, depth, Role.PLAIN) }
        return value?.let { item(it, end, depth, roleUnder(key, it)) }
    }

    /** What the member under [key], whose item ends at [after], holds, by its name. */
    private fun roleUnder(
        key: Head,
        after: Int,
    ): Role =
        COSE_MEMBERS.entries
            .firstOrNull { (name, _) ->
                key.major == TEXT &&
                    !key.indefinite &&
                    name.size == after - key.next &&
                    name.indices.all { name[it] == bytes[key.next + it] }
            }?.value ?: Role.PLAIN

    private fun deeper(depth: Int): Int {
        if (depth >= MAX_CBOR_NESTING) reject(RejectionReason.MALFORMED, MdocPhrases.NESTED_TOO_DEEPLY)
        return depth + 1
    }

    private companion object {
        const val UNSIGNED = 0
        const val NEGATIVE = 1
        const val BYTES = 2
        const val TEXT = 3
        const val ARRAY = 4
        const val MAP = 5
        const val TAG = 6
        const val SIMPLE = 7

        const val BYTE = 0xFF
        const val MAJOR_SHIFT = 5
        const val ADDITIONAL = 0x1F
        const val ONE_BYTE = 24
        const val EIGHT_BYTES = 27
        const val INDEFINITE = 31
        const val BREAK: Byte = -1

        const val EMBEDDED_CBOR_TAG = 24L
        const val PROTECTED_HEADER = 0L
        const val UNPROTECTED_HEADER = 1L
        const val PAYLOAD = 2L

        val COSE_MEMBERS =
            mapOf(
                "issuerAuth".toByteArray() to Role.COSE,
                "deviceSignature".toByteArray() to Role.COSE,
                "deviceMac".toByteArray() to Role.COSE,
                "deviceKey".toByteArray() to Role.LABELLED,
            )
    }
}
