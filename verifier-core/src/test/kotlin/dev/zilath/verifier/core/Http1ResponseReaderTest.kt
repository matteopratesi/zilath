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

import org.assertj.core.api.Assertions.assertThat
import org.assertj.core.api.Assertions.assertThatThrownBy
import org.junit.jupiter.api.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.net.http.HttpTimeoutException
import java.util.zip.CRC32
import java.util.zip.GZIPOutputStream

class Http1ResponseReaderTest {
    private fun read(
        raw: String,
        limit: Int = LIMIT,
    ): PinnedResponse = Http1ResponseReader(ByteArrayInputStream(raw.toByteArray(Charsets.ISO_8859_1)), limit).read()

    private fun bodyOf(raw: String) = read(raw).body?.toString(Charsets.ISO_8859_1)

    @Test
    fun `a 200 body is read as its framing says`() {
        assertThat(bodyOf("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello")).isEqualTo("hello")
        assertThat(
            bodyOf(
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" +
                    "5;name=value\r\nhello\r\n6\r\n world\r\n0\r\nTrailer-Field: ignored\r\n\r\n",
            ),
        ).isEqualTo("hello world")
        assertThat(bodyOf("HTTP/1.0 200 OK\r\n\r\nread to the end")).isEqualTo("read to the end")
        assertThat(bodyOf("HTTP/1.1 200\r\ncontent-LENGTH: 0\r\n\r\n")).isEmpty()
        assertThat(bodyOf("HTTP/1.1 200 OK\nContent-Length: 2\n\nok")).isEqualTo("ok")
        assertThat(bodyOf("HTTP/1.1 200 OK\r\nContent-Encoding: identity\r\nContent-Length: 2\r\n\r\nok"))
            .isEqualTo("ok")
        assertThat(bodyOf("HTTP/1.1 200 OK\r\nContent-Length: $LIMIT\r\n\r\n" + "a".repeat(LIMIT))).hasSize(LIMIT)
    }

    @Test
    fun `interim responses are skipped`() {
        assertThat(
            bodyOf("HTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"),
        ).isEqualTo("ok")
    }

    @Test
    fun `another status is returned without its body being read`() {
        val response = read("HTTP/1.1 404 Not Found\r\nContent-Length: 999999999\r\nTransfer-Encoding: x\r\n\r\n")
        assertThat(response.status).isEqualTo(404)
        assertThat(response.body).isNull()
    }

    @Test
    fun `a response it would have to guess how to read is refused`() {
        mapOf(
            "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\nhello" to
                "the response has both Transfer-Encoding and Content-Length",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n" to
                "the response's Transfer-Encoding is not chunked",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n" to
                "the response's Transfer-Encoding is not chunked",
            "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\nhello" to "a malformed Content-Length",
            "HTTP/1.1 200 OK\r\nContent-Length: 5, 5\r\n\r\nhello" to "a malformed Content-Length",
            "HTTP/1.1 200 OK\r\nContent-Length: -1\r\n\r\n" to "a malformed Content-Length",
            "HTTP/1.1 200 OK\r\nContent-Length: 1234567890123456789\r\n\r\n" to "a malformed Content-Length",
            "HTTP/1.1 200 OK\r\nContent-Encoding: br\r\nContent-Length: 2\r\n\r\nok" to
                "the response is content-encoded, which the request did not accept",
            "HTTP/1.1 200 OK\r\nContent-Encoding: gzip, gzip\r\n\r\n" to
                "the response is content-encoded, which the request did not accept",
            "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Encoding: gzip\r\n\r\n" to
                "the response is content-encoded, which the request did not accept",
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: h2c\r\n\r\n" to
                "the server switched protocols, which the request did not ask for",
            "HTTP/1.1 100 Continue\r\n\r\n".repeat(5) + "HTTP/1.1 200 OK\r\n\r\n" to
                "no final response after 4 interim ones",
        ).forEach { (raw, why) -> assertRefused(raw, why) }
    }

    @Test
    fun `a malformed head is refused`() {
        mapOf(
            "" to "the server closed the connection unanswered",
            "SSH-2.0-OpenSSH_9.8\r\n\r\n" to "not an HTTP/1.x response",
            "HTTP/2 200\r\n\r\n" to "not an HTTP/1.x response",
            "HTTP/1.1 20 OK\r\n\r\n" to "not an HTTP/1.x response",
            "HTTP/1.1 200 OK\r\nFolded: a\r\n b\r\n\r\n" to "a header line without a name",
            "HTTP/1.1 200 OK\r\nno colon here\r\n\r\n" to "a header line without a name",
            "HTTP/1.1 200 OK\r\n: no name\r\n\r\n" to "a header line without a name",
            "HTTP/1.1 200 OK\r\nBad Name: x\r\n\r\n" to "a malformed header name",
            "HTTP/1.1 200 OK\r\nX: a\rb\r\n\r\n" to "a bare CR in the response",
            "HTTP/1.1 200 OK\r\nX: " + "a".repeat(8 * 1024) + "\r\n\r\n" to "a response line longer than 8192 bytes",
            "HTTP/1.1 200 OK\r\n" + "X: ${"a".repeat(1000)}\r\n".repeat(70) + "\r\n" to
                "a response head longer than 65536 bytes",
            "HTTP/1.1 200 OK\r\nX: a\r\n" to "the response ended early",
            "HTTP/1.1 200 OK\r\nX: a" to "the response ended early",
        ).forEach { (raw, why) -> assertRefused(raw, why) }
    }

    @Test
    fun `a malformed body is refused`() {
        val chunked = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
        mapOf(
            "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nshort" to "the response ended early",
            "${chunked}zz\r\n" to "a malformed chunk size",
            "$chunked\r\n" to "a malformed chunk size",
            "${chunked}1234567890abcdef\r\n" to "a malformed chunk size",
            "${chunked}5\r\nhelloXX\r\n0\r\n\r\n" to "a chunk not followed by CRLF",
            "${chunked}5\r\nhel" to "the response ended early",
            "${chunked}5\r\nhello\r\n" to "the response ended early",
            "${chunked}0\r\n" to "the response ended early",
        ).forEach { (raw, why) -> assertRefused(raw, why) }
    }

    @Test
    fun `a body over the limit is refused, whatever frames it`() {
        val tooLong = "a".repeat(LIMIT + 1)
        listOf(
            "HTTP/1.1 200 OK\r\nContent-Length: ${LIMIT + 1}\r\n\r\n",
            "HTTP/1.1 200 OK\r\n\r\n$tooLong",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n${(LIMIT + 1).toString(16)}\r\n$tooLong\r\n0\r\n\r\n",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" +
                "200\r\n${"a".repeat(512)}\r\n".repeat(2) + "1\r\na\r\n0\r\n\r\n",
        ).forEach { assertRefused(it, "response larger than $LIMIT bytes") }
    }

    private fun gzip(text: String): ByteArray {
        val out = ByteArrayOutputStream()
        GZIPOutputStream(out).use { it.write(text.toByteArray()) }
        return out.toByteArray()
    }

    private fun readGzip(
        body: ByteArray,
        limit: Int = LIMIT,
    ): PinnedResponse {
        val head = "HTTP/1.1 200 OK\r\nContent-Encoding: GZIP\r\nContent-Length: ${body.size}\r\n\r\n"
        return Http1ResponseReader(ByteArrayInputStream(head.toByteArray() + body), limit).read()
    }

    /** [gzip] with the optional header fields of RFC 1952 [flags] put in, [extra] being their bytes. */
    private fun withFields(
        flags: Int,
        extra: ByteArray,
    ): ByteArray {
        val plain = gzip("fields")
        val header = plain.copyOfRange(0, 10).also { it[3] = flags.toByte() }
        return header + extra + plain.copyOfRange(10, plain.size)
    }

    @Test
    fun `a gzip body is inflated, up to the limit on what comes out`() {
        assertThat(readGzip(gzip("the document")).body?.toString(Charsets.UTF_8)).isEqualTo("the document")
        assertThat(readGzip(gzip("a".repeat(LIMIT))).body).hasSize(LIMIT)
        assertThatThrownBy { readGzip(gzip("a".repeat(LIMIT + 1))) }
            .isInstanceOf(IOException::class.java)
            .hasMessage("response larger than $LIMIT bytes")
    }

    @Test
    fun `a gzip bomb stops at the limit`() {
        val bomb = gzip("a".repeat(64 * 1024 * 1024))
        assertThatThrownBy { readGzip(bomb, limit = 1 shl 20) }
            .isInstanceOf(IOException::class.java)
            .hasMessage("response larger than ${1 shl 20} bytes")
    }

    @Test
    fun `the optional header fields of a gzip stream are read over`() {
        val extra = byteArrayOf(2, 0, 7, 7)
        val name = "list".toByteArray() + 0
        val fields = withFields(0x04 or 0x08 or 0x10, extra + name + name)
        assertThat(readGzip(fields).body?.toString(Charsets.UTF_8)).isEqualTo("fields")
        val header = gzip("fields").copyOfRange(0, 10).also { it[3] = 0x02 }
        val crc = CRC32().apply { update(header) }.value
        val checked = withFields(0x02, byteArrayOf(crc.toByte(), (crc shr 8).toByte()))
        assertThat(readGzip(checked).body?.toString(Charsets.UTF_8)).isEqualTo("fields")
    }

    @Test
    fun `a gzip stream that is not exactly one well formed member is refused`() {
        val whole = gzip("the document")

        fun flipped(at: Int) = whole.copyOf().also { it[at] = (it[at].toInt() xor 1).toByte() }
        mapOf(
            "empty" to ByteArray(0),
            "not gzip" to "the document".toByteArray(),
            "header only" to whole.copyOfRange(0, 10),
            "truncated" to whole.copyOfRange(0, whole.size - 9),
            "no trailer" to whole.copyOfRange(0, whole.size - 1),
            "trailing garbage" to whole + 0,
            "two members" to whole + whole,
            "bad checksum" to flipped(whole.size - 8),
            "bad length" to flipped(whole.size - 1),
            "bad method" to flipped(2),
            "reserved flag" to whole.copyOf().also { it[3] = 0x20 },
            "bad header checksum" to withFields(0x02, byteArrayOf(0, 0)),
            "unterminated name" to whole.copyOfRange(0, 10).also { it[3] = 0x08 } + "list".toByteArray(),
            "bad data" to whole.copyOfRange(0, 10) + byteArrayOf(-1, -1, -1, -1, -1, -1, -1, -1, -1, -1),
        ).forEach { (what, body) ->
            assertThatThrownBy { readGzip(body) }
                .describedAs(what)
                .isInstanceOf(IOException::class.java)
        }
    }

    @Test
    fun `inflating stops when the time is up`() {
        val head = "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n\r\n"
        val input = ByteArrayInputStream(head.toByteArray() + gzip("the document"))
        val reader = Http1ResponseReader(input, LIMIT) { throw HttpTimeoutException("late") }
        assertThatThrownBy { reader.read() }.isInstanceOf(HttpTimeoutException::class.java)
    }

    private fun assertRefused(
        raw: String,
        why: String,
    ) {
        assertThatThrownBy { read(raw) }
            .describedAs(raw.take(80))
            .isInstanceOf(IOException::class.java)
            .hasMessage(why)
    }

    private companion object {
        const val LIMIT = 1024
    }
}
