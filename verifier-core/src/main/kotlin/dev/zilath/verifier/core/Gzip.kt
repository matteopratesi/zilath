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

import java.io.ByteArrayOutputStream
import java.io.IOException
import java.util.zip.CRC32
import java.util.zip.DataFormatException
import java.util.zip.Inflater

/**
 * The content of [compressed], which must be exactly one gzip member (RFC 1952), of at most
 * [maxBytes] once inflated: an [IOException] for anything else — a second member or other bytes
 * after the first, a stream cut short, a wrong checksum or length — and as soon as the output
 * would pass [maxBytes]. [checkTime] is called before each block of output, and ends the work
 * by throwing.
 *
 * Not `GZIPInputStream`, which overlooks some of what may follow a member.
 */
internal fun gunzip(
    compressed: ByteArray,
    maxBytes: Int,
    checkTime: () -> Unit,
): ByteArray {
    val start = dataStart(compressed)
    val inflater = Inflater(true)
    return try {
        inflater.setInput(compressed, start, compressed.size - start)
        val content = inflated(inflater, maxBytes, checkTime)
        checkTrailer(compressed, inflater.remaining, content)
        content
    } catch (broken: DataFormatException) {
        throw IOException("a malformed gzip body", broken)
    } finally {
        inflater.end()
    }
}

private fun inflated(
    inflater: Inflater,
    maxBytes: Int,
    checkTime: () -> Unit,
): ByteArray {
    val buffer = ByteArray(BUFFER_BYTES)
    val output = ByteArrayOutputStream()
    while (!inflater.finished()) {
        checkTime()
        val produced = inflater.inflate(buffer)
        // Nothing out before the end: the data stops short of it.
        if (produced == 0 && !inflater.finished()) malformedGzip()
        if (output.size() + produced > maxBytes) throw IOException("response larger than $maxBytes bytes")
        output.write(buffer, 0, produced)
    }
    return output.toByteArray()
}

/** Where the deflate data begins: past the header and whichever optional fields its flags name. */
private fun dataStart(bytes: ByteArray): Int {
    val gzip = bytes.size >= HEADER_BYTES && littleEndian(bytes, 0, 2) == MAGIC && bytes[2].toInt() == DEFLATE
    if (!gzip) malformedGzip()
    val flags = bytes[FLAGS_AT].toInt()
    if (flags and RESERVED_FLAGS != 0) malformedGzip()
    var at = HEADER_BYTES
    if (flags and EXTRA != 0) at += 2 + littleEndian(bytes, at, 2).toInt()
    if (flags and NAME != 0) at = afterZero(bytes, at)
    if (flags and COMMENT != 0) at = afterZero(bytes, at)
    if (flags and HEADER_CHECKSUM != 0) at = afterHeaderChecksum(bytes, at)
    if (at > bytes.size) malformedGzip()
    return at
}

/** Past the zero-terminated string that starts at [from]. */
private fun afterZero(
    bytes: ByteArray,
    from: Int,
): Int {
    var at = from
    while (at < bytes.size && bytes[at].toInt() != 0) at++
    if (at >= bytes.size) malformedGzip()
    return at + 1
}

/** Past the CRC-16 at [at], which is that of the header before it. */
private fun afterHeaderChecksum(
    bytes: ByteArray,
    at: Int,
): Int {
    val stated = littleEndian(bytes, at, 2)
    val crc = CRC32().apply { update(bytes, 0, at) }.value
    if (stated != (crc and LOW_16_BITS)) malformedGzip()
    return at + 2
}

/** The 8 bytes after the data: the CRC-32 and the length, modulo 2^32, of the content. */
private fun checkTrailer(
    bytes: ByteArray,
    remaining: Int,
    content: ByteArray,
) {
    if (remaining != TRAILER_BYTES) malformedGzip()
    val at = bytes.size - TRAILER_BYTES
    val crc = CRC32().apply { update(content) }.value
    if (littleEndian(bytes, at, WORD_BYTES) != crc) malformedGzip()
    if (littleEndian(bytes, at + WORD_BYTES, WORD_BYTES) != content.size.toLong()) malformedGzip()
}

/** [count] bytes from [at] as an unsigned number, the first the lowest. */
private fun littleEndian(
    bytes: ByteArray,
    at: Int,
    count: Int,
): Long {
    if (at + count > bytes.size) malformedGzip()
    return (0 until count).fold(0L) { value, index ->
        value or (bytes[at + index].toUByte().toLong() shl (index * Byte.SIZE_BITS))
    }
}

private fun malformedGzip(): Nothing = throw IOException("a malformed gzip body")

private const val MAGIC = 0x8b1fL
private const val DEFLATE = 8
private const val FLAGS_AT = 3
private const val HEADER_BYTES = 10
private const val HEADER_CHECKSUM = 0x02
private const val EXTRA = 0x04
private const val NAME = 0x08
private const val COMMENT = 0x10
private const val RESERVED_FLAGS = 0xe0
private const val TRAILER_BYTES = 8
private const val WORD_BYTES = 4
private const val LOW_16_BITS = 0xffffL
private const val BUFFER_BYTES = 8 * 1024
