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

import com.sun.net.httpserver.HttpExchange
import com.sun.net.httpserver.HttpServer
import dev.zilath.verifier.core.HttpDocumentFetcher.Destinations.PUBLIC_AND_LOOPBACK
import org.assertj.core.api.Assertions.assertThat
import org.assertj.core.api.Assertions.assertThatThrownBy
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Test
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.UnknownHostException
import java.net.http.HttpTimeoutException
import java.time.Duration
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.zip.GZIPOutputStream

class HttpDocumentFetcherTest {
    /** Every path the server was asked for, in order. */
    private val requested = ConcurrentLinkedQueue<String>()

    private val server =
        // The address the URLs below name: the JVM's loopback address may be ::1 instead.
        HttpServer.create(InetSocketAddress(InetAddress.getByName(LOOPBACK), 0), 0).apply {
            executor = Executors.newCachedThreadPool()
            createContext("/") { exchange ->
                requested += exchange.requestURI.path
                exchange.use { answer(it) }
            }
            start()
        }

    private val base = "http://$LOOPBACK:${server.address.port}"

    /** Names the tests resolve, and every name the fetcher asked to resolve. */
    private val names =
        mapOf(
            "public.example" to listOf("93.184.215.14"),
            "internal.example" to listOf("10.0.0.5"),
            "metadata.example" to listOf("169.254.169.254"),
            "mixed.example" to listOf("93.184.215.14", "192.168.1.10"),
            "nothing.example" to emptyList(),
            // Answered late below; never reached, whatever it answers.
            "slow.example" to listOf("10.0.0.6"),
        )
    private val resolved = ConcurrentLinkedQueue<String>()

    /** Held shut, it keeps every lookup of a `blocked` name from answering; counts them in. */
    private val release = CountDownLatch(1)
    private val blockedLookups = CountDownLatch(HttpDocumentFetcher.MAX_CONCURRENT_LOOKUPS)

    private fun fetcher(destinations: HttpDocumentFetcher.Destinations = PUBLIC_AND_LOOPBACK) =
        HttpDocumentFetcher(
            connectTimeout = Duration.ofSeconds(2),
            totalTimeout = TOTAL_TIMEOUT,
            maxResponseBytes = LIMIT,
            destinations = destinations,
            sslContext = null,
            resolve = { host ->
                resolved += host
                if (host == "slow.example") Thread.sleep(STALL.toMillis())
                if (host.startsWith("blocked")) {
                    blockedLookups.countDown()
                    release.await()
                }
                val addresses = if (host.startsWith("blocked")) listOf("10.0.0.7") else names[host]
                addresses?.map(InetAddress::getByName) ?: InetAddress.getAllByName(host).toList()
            },
        )

    @AfterEach
    fun stop() {
        release.countDown()
        server.stop(0)
    }

    @Test
    fun `a 200 is the document`() {
        assertThat(fetcher().fetch("$base/document")).isEqualTo("the document")
    }

    @Test
    fun `404 and 410 are the server saying there is no such document, anything else a failure`() {
        for (status in listOf(404, 410)) {
            assertThatThrownBy { fetcher().fetch("$base/status/$status") }
                .describedAs("HTTP $status")
                .isInstanceOf(DocumentNotFoundException::class.java)
                .hasMessage("the server answered $status")
        }
        for (status in listOf(204, 500, 503)) {
            assertThatThrownBy { fetcher().fetch("$base/status/$status") }
                .describedAs("HTTP $status")
                .isInstanceOf(IOException::class.java)
                .isNotInstanceOf(DocumentNotFoundException::class.java)
                .hasMessage("the server answered $status")
        }
    }

    @Test
    fun `a redirect is a failure, and its target is never asked for`() {
        assertThatThrownBy { fetcher().fetch("$base/redirect") }
            .isInstanceOf(IOException::class.java)
            .isNotInstanceOf(DocumentNotFoundException::class.java)
            .hasMessage("the server answered 302")
        assertThat(requested).containsExactly("/redirect")
    }

    @Test
    fun `a body longer than the limit is refused, declared or not`() {
        for (path in listOf("/large-declared", "/large-chunked")) {
            assertThatThrownBy { fetcher().fetch("$base$path") }
                .describedAs(path)
                .isInstanceOf(IOException::class.java)
                .hasMessageContaining("response larger than $LIMIT bytes")
        }
        assertThat(fetcher().fetch("$base/at-limit")).hasSize(LIMIT)
    }

    @Test
    fun `a declared length over the limit is refused before the body is read`() {
        // The server declares too much, sends a little and stalls: only the declared length
        // can refuse it before the timeout.
        assertThatThrownBy { fetcher().fetch("$base/large-declared-stalling") }
            .isInstanceOf(IOException::class.java)
            .isNotInstanceOf(HttpTimeoutException::class.java)
            .hasMessageContaining("response larger than $LIMIT bytes")
    }

    @Test
    fun `a response that does not arrive whole in time is abandoned`() {
        for (path in listOf("/slow-headers", "/slow-body")) {
            val started = System.nanoTime()
            assertThatThrownBy { fetcher().fetch("$base$path") }
                .describedAs(path)
                .isInstanceOf(HttpTimeoutException::class.java)
            assertThat(Duration.ofNanos(System.nanoTime() - started)).isLessThan(STALL)
        }
    }

    @Test
    fun `the time to inflate a gzip body counts against the same deadline`() {
        // A few dozen kilobytes that arrive at once and take far longer than the timeout to inflate.
        assertThat(bomb.size).isLessThan(128 * LIMIT)
        val fetcher =
            HttpDocumentFetcher(
                Duration.ofSeconds(2),
                INFLATE_TIMEOUT,
                INFLATED_BYTES,
                destinations = PUBLIC_AND_LOOPBACK,
                sslContext = null,
                resolve = { InetAddress.getAllByName(it).toList() },
            )
        assertThatThrownBy { fetcher.fetch("$base/gzip-bomb") }
            .isInstanceOf(HttpTimeoutException::class.java)
    }

    @Test
    fun `a name lookup that does not answer counts against the same deadline`() {
        val started = System.nanoTime()
        assertThatThrownBy { fetcher().fetch("https://slow.example/status/1") }
            .isInstanceOf(HttpTimeoutException::class.java)
            .hasMessageStartingWith("the name lookup did not complete within")
        assertThat(Duration.ofNanos(System.nanoTime() - started)).isLessThan(STALL)
    }

    @Test
    fun `the lookup and the exchange share one deadline`() {
        // A lookup that takes most of the second, then a server that never answers: the fetch
        // gives up once the second is over, not a second after the lookup.
        val lateLookup =
            HttpDocumentFetcher(
                Duration.ofSeconds(2),
                Duration.ofSeconds(1),
                LIMIT,
                destinations = PUBLIC_AND_LOOPBACK,
                sslContext = null,
                resolve = { host ->
                    Thread.sleep(LATE_LOOKUP.toMillis())
                    InetAddress.getAllByName(host).toList()
                },
            )
        val started = System.nanoTime()
        assertThatThrownBy { lateLookup.fetch("$base/slow-headers") }
            .isInstanceOf(HttpTimeoutException::class.java)
        assertThat(Duration.ofNanos(System.nanoTime() - started)).isLessThan(Duration.ofMillis(1600))
    }

    @Test
    fun `lookups that outlive their fetches are bounded, and a fetch past the bound is refused`() {
        val fetcher = fetcher()
        val callers = Executors.newFixedThreadPool(HttpDocumentFetcher.MAX_CONCURRENT_LOOKUPS)
        try {
            repeat(HttpDocumentFetcher.MAX_CONCURRENT_LOOKUPS) {
                callers.submit { runCatching { fetcher.fetch("https://blocked$it.example/status/1") } }
            }
            assertThat(blockedLookups.await(STALL.toMillis(), TimeUnit.MILLISECONDS)).isTrue()
            assertThatThrownBy { fetcher.fetch("$base/document") }
                .isInstanceOf(LookupSlotsTakenException::class.java)
                .hasMessage(
                    "refused: ${HttpDocumentFetcher.MAX_CONCURRENT_LOOKUPS} name lookups already in progress",
                )
            assertThat(requested).isEmpty()
            release.countDown()
            // Once the lookups return, their threads are free again.
            awaitCondition { runCatching { fetcher.fetch("$base/document") }.isSuccess }
        } finally {
            callers.shutdownNow()
        }
    }

    @OptIn(InternalZilathApi::class)
    @Test
    fun `the hosts a trust evaluator depends on are reached while strangers hold every lookup`() {
        val fetcher = fetcher()
        val callers = Executors.newFixedThreadPool(HttpDocumentFetcher.MAX_CONCURRENT_LOOKUPS)
        try {
            repeat(HttpDocumentFetcher.MAX_CONCURRENT_LOOKUPS) {
                callers.submit { runCatching { fetcher.fetch("https://blocked$it.example/status/1") } }
            }
            assertThat(blockedLookups.await(STALL.toMillis(), TimeUnit.MILLISECONDS)).isTrue()
            fetcher.keepRoomFor("https://ta.example", "https://fetch.example/fetch", listOf(base), Duration.ofHours(1))
            assertThat(fetcher.fetch("$base/document")).isEqualTo("the document")
            assertThatThrownBy { fetcher.fetch("http://localhost:${server.address.port}/document") }
                .isInstanceOf(LookupSlotsTakenException::class.java)
            fetcher.keepRoomFor("https://ta.example", "http://localhost/fetch", emptyList(), Duration.ZERO)
            assertThat(fetcher.fetch("http://localhost:${server.address.port}/document")).isEqualTo("the document")
        } finally {
            callers.shutdownNow()
        }
    }

    private fun awaitCondition(condition: () -> Boolean) {
        val until = System.nanoTime() + STALL.toNanos()
        while (!condition()) {
            check(System.nanoTime() < until) { "condition not met within $STALL" }
            Thread.sleep(POLL_MILLIS)
        }
    }

    @Test
    fun `a host that resolves to an internal address is refused before anything is sent`() {
        val refusing = fetcher(destinations = HttpDocumentFetcher.Destinations.PUBLIC)
        for (url in listOf(
            "https://internal.example/.well-known/openid-federation",
            "https://metadata.example/latest/meta-data/",
            "https://mixed.example/status/1",
            "https://nothing.example/status/1",
            "$base/document",
            "http://localhost:${server.address.port}/document",
        )) {
            assertThatThrownBy { refusing.fetch(url) }
                .describedAs(url)
                .isInstanceOf(IOException::class.java)
                .hasMessageContaining("refused:")
                .hasMessageContaining("resolves to an address this fetcher does not reach")
        }
        assertThat(requested).isEmpty()
    }

    @Test
    fun `a request longer than the bound is refused before anything connects`() {
        assertThatThrownBy { fetcher().fetch("$base/" + "a".repeat(9 * 1024)) }
            .isInstanceOf(IOException::class.java)
            .hasMessage("refused: a request longer than 8192 bytes")
        assertThat(requested).isEmpty()
    }

    @Test
    fun `a URL longer than a request is refused before anything is done with it`() {
        // Combining marks of alternating classes, which a normalizer sorts: at this length the
        // ASCII form of the URL alone would cost a core for tens of milliseconds, and at a
        // megabyte for minutes.
        val marks = "\u0301\u0327".repeat(MAX_REQUEST_BYTES / 2)
        assertThatThrownBy { fetcher().fetch("https://public.example/$marks") }
            .isInstanceOf(UnusableUrlException::class.java)
            .hasMessage("refused: a request longer than 8192 bytes")
        assertThat(resolved).isEmpty()
    }

    @Test
    fun `loopback alone refuses a name that resolves anywhere else`() {
        val loopbackOnly = fetcher(destinations = HttpDocumentFetcher.Destinations.LOOPBACK)
        assertThat(loopbackOnly.fetch("$base/document")).isEqualTo("the document")
        assertThatThrownBy { loopbackOnly.fetch("https://public.example/status/1") }
            .isInstanceOf(IOException::class.java)
            .hasMessage("refused: public.example resolves to an address this fetcher does not reach")
        assertThat(requested).containsExactly("/document")
    }

    @Test
    fun `a URL outside the shape rule is refused before its host is even resolved`() {
        for (url in listOf(
            "http://public.example/status/1",
            "https://10.0.0.5/status/1",
            "https://2130706433/status/1",
            "https://user@public.example/status/1",
            "https://public.example/status/1#fragment",
            "ftp://public.example/status/1",
            "not a url",
        )) {
            assertThatThrownBy { fetcher().fetch(url) }
                .describedAs(url)
                .isInstanceOf(UnusableUrlException::class.java)
                .hasMessage("refused: not a URL this fetcher dereferences")
        }
        assertThat(resolved).isEmpty()
    }

    @Test
    fun `a name that does not resolve is a failure, not a missing document`() {
        val unresolvable =
            HttpDocumentFetcher(
                Duration.ofSeconds(2),
                TOTAL_TIMEOUT,
                LIMIT,
                destinations = HttpDocumentFetcher.Destinations.PUBLIC,
                sslContext = null,
                resolve = { throw UnknownHostException(it) },
            )
        assertThatThrownBy { unresolvable.fetch("https://gone.example/status/1") }
            .isInstanceOf(UnknownHostException::class.java)
    }

    @Test
    fun `a port beyond 65535 is refused as any unusable url`() {
        assertThatThrownBy { fetcher().fetch("https://public.example:70000/status/1") }
            .isInstanceOf(UnusableUrlException::class.java)
    }

    @Test
    fun `the timeouts are at most an hour`() {
        val beyond = Duration.ofHours(1).plusMillis(1)
        assertThatThrownBy { HttpDocumentFetcher(connectTimeout = beyond) }
            .isInstanceOf(IllegalArgumentException::class.java)
        assertThatThrownBy { HttpDocumentFetcher(totalTimeout = beyond) }
            .isInstanceOf(IllegalArgumentException::class.java)
        HttpDocumentFetcher(connectTimeout = Duration.ofHours(1), totalTimeout = Duration.ofHours(1))
    }

    @Test
    fun `the bounds must be positive`() {
        assertThatThrownBy { HttpDocumentFetcher(connectTimeout = Duration.ZERO) }
            .isInstanceOf(IllegalArgumentException::class.java)
        assertThatThrownBy { HttpDocumentFetcher(totalTimeout = Duration.ofSeconds(-1)) }
            .isInstanceOf(IllegalArgumentException::class.java)
        assertThatThrownBy { HttpDocumentFetcher(maxResponseBytes = 0) }
            .isInstanceOf(IllegalArgumentException::class.java)
    }

    private val bomb by lazy {
        val out = ByteArrayOutputStream()
        GZIPOutputStream(out).use { gzip -> repeat(INFLATED_BYTES / LIMIT) { gzip.write(ByteArray(LIMIT)) } }
        out.toByteArray()
    }

    private fun answer(exchange: HttpExchange) {
        val path = exchange.requestURI.path
        when {
            path == "/document" -> exchange.send(200, "the document".toByteArray())
            path.startsWith("/status/") -> exchange.sendStatus(path.removePrefix("/status/").toInt())
            path == "/redirect" -> {
                exchange.responseHeaders.add("Location", "/document")
                exchange.sendStatus(302)
            }
            path == "/large-declared" -> exchange.send(200, ByteArray(LIMIT + 1))
            path == "/large-chunked" -> {
                exchange.sendResponseHeaders(200, 0)
                runCatching { repeat(4) { exchange.responseBody.write(ByteArray(LIMIT / 2)) } }
            }
            path == "/at-limit" -> exchange.send(200, ByteArray(LIMIT) { 'a'.code.toByte() })
            path == "/large-declared-stalling" -> {
                exchange.sendResponseHeaders(200, LIMIT + 1L)
                runCatching {
                    exchange.responseBody.write(ByteArray(PARTIAL))
                    exchange.responseBody.flush()
                }
                Thread.sleep(STALL.toMillis())
            }
            path == "/gzip-bomb" -> {
                exchange.responseHeaders.add("Content-Encoding", "gzip")
                exchange.send(200, bomb)
            }
            path == "/slow-headers" -> Thread.sleep(STALL.toMillis())
            path == "/slow-body" -> {
                exchange.sendResponseHeaders(200, 0)
                exchange.responseBody.write("the begin".toByteArray())
                exchange.responseBody.flush()
                Thread.sleep(STALL.toMillis())
            }
            else -> exchange.sendStatus(404)
        }
    }

    private fun HttpExchange.send(
        status: Int,
        body: ByteArray,
    ) {
        sendResponseHeaders(status, body.size.toLong())
        runCatching { responseBody.write(body) }
    }

    private fun HttpExchange.sendStatus(status: Int) = sendResponseHeaders(status, -1)

    private companion object {
        const val LOOPBACK = "127.0.0.1"
        const val LIMIT = 1024
        const val PARTIAL = 16
        const val POLL_MILLIS = 20L
        const val INFLATED_BYTES = 64 * 1024 * 1024
        val INFLATE_TIMEOUT: Duration = Duration.ofMillis(50)
        val LATE_LOOKUP: Duration = Duration.ofMillis(900)
        val TOTAL_TIMEOUT: Duration = Duration.ofMillis(500)

        /** How long the slow handlers stall: well past the timeout. */
        val STALL: Duration = Duration.ofSeconds(3)
    }
}
