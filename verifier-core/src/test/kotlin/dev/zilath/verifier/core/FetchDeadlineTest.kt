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

import dev.zilath.verifier.core.SelfSignedTls.CERTIFIED_NAME
import org.assertj.core.api.Assertions.assertThat
import org.assertj.core.api.Assertions.assertThatThrownBy
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Test
import java.io.ByteArrayOutputStream
import java.io.Closeable
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.URI
import java.net.http.HttpTimeoutException
import java.time.Duration
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicLong
import java.util.zip.GZIPOutputStream
import javax.net.ssl.SSLSocket
import kotlin.concurrent.thread

/**
 * A fetch ends when its time is up, whatever the server does with the connection. Each server
 * here misbehaves until [STALL] and then hangs up, which is when a fetch without a deadline of
 * its own would end.
 */
class FetchDeadlineTest {
    private val loopback = InetAddress.getByName("127.0.0.1")
    private val opened = ConcurrentLinkedQueue<Closeable>()

    @AfterEach
    fun hangUp() = opened.forEach { runCatching { it.close() } }

    /** Accepts one connection on a port of its own, and hands it to [serve] on a thread of its own. */
    private fun listen(
        receiveBufferBytes: Int? = null,
        serve: (Socket) -> Unit,
    ): Int {
        val listener = ServerSocket()
        opened += listener
        if (receiveBufferBytes != null) listener.receiveBufferSize = receiveBufferBytes
        listener.bind(InetSocketAddress(loopback, 0))
        thread(isDaemon = true) {
            runCatching {
                listener.accept().use { connection ->
                    opened += connection
                    serve(connection)
                }
            }
        }
        return listener.localPort
    }

    /** Sends what [next] returns, a byte every [DRIP], until it returns -1 or [STALL] is over. */
    private fun Socket.drip(next: () -> Int) {
        val until = System.nanoTime() + STALL.toNanos()
        var byte = next()
        while (byte != -1 && System.nanoTime() < until) {
            getOutputStream().write(byte)
            Thread.sleep(DRIP.toMillis())
            byte = next()
        }
    }

    /** A host that starts a TLS record as long as they come and never gets to its end. */
    private fun drippingHandshake(): Int {
        val header = ArrayDeque(listOf(0x16, 0x03, 0x03, 0x40, 0x00))
        return listen { it.drip { header.removeFirstOrNull() ?: 0 } }
    }

    private fun Socket.asTlsServer(): SSLSocket =
        (SelfSignedTls.serverContext.socketFactory.createSocket(this, null, port, true) as SSLSocket).apply {
            useClientMode = false
            enabledProtocols = arrayOf("TLSv1.3")
            startHandshake()
        }

    private class Ended(
        val failure: Throwable?,
        val after: Duration,
    )

    private fun fetchFrom(
        port: Int,
        totalTimeout: Duration,
    ): CompletableFuture<Ended> {
        val fetcher =
            HttpDocumentFetcher(
                Duration.ofSeconds(2),
                totalTimeout,
                HttpDocumentFetcher.DEFAULT_MAX_RESPONSE_BYTES,
                destinations = HttpDocumentFetcher.Destinations.LOOPBACK,
                sslContext = SelfSignedTls.clientContext,
                resolve = { listOf(loopback) },
            )
        val ended = CompletableFuture<Ended>()
        thread(isDaemon = true) {
            val started = System.nanoTime()
            val failure = runCatching { fetcher.fetch("https://$CERTIFIED_NAME:$port/document") }.exceptionOrNull()
            ended.complete(Ended(failure, Duration.ofNanos(System.nanoTime() - started)))
        }
        return ended
    }

    private fun assertTimedOut(fetch: CompletableFuture<Ended>) {
        val ended = fetch.get(STALL.toMillis() * 2, TimeUnit.MILLISECONDS)
        assertThat(ended.failure).isInstanceOf(HttpTimeoutException::class.java)
        assertThat(ended.after).isLessThan(STALL)
    }

    @Test
    fun `a handshake dripped a byte at a time ends when the fetch's time is up`() {
        assertTimedOut(fetchFrom(drippingHandshake(), SHORT))
    }

    @Test
    fun `a response record dripped a byte at a time ends when the fetch's time is up`() {
        val answering = CompletableFuture<Unit>()
        val dripping = CompletableFuture<Unit>()
        val tlsPort =
            listen { connection ->
                connection.asTlsServer().apply {
                    inputStream.read(ByteArray(REQUEST_ROOM))
                    answering.complete(Unit)
                    // Written earlier, the record could go through with the end of the handshake.
                    dripping.get(STALL.toMillis(), TimeUnit.MILLISECONDS)
                    outputStream.write("HTTP/1.1 200 OK\r\nContent-Length: 12\r\n\r\nthe document".toByteArray())
                    outputStream.flush()
                    Thread.sleep(STALL.toMillis())
                }
            }
        // Between the two, a relay that lets the handshake through and then drips the record.
        val relayPort =
            listen { client ->
                Socket(loopback, tlsPort).use { upstream ->
                    thread(isDaemon = true) {
                        runCatching { client.inputStream.copyTo(upstream.outputStream, bufferSize = 1) }
                    }
                    while (!answering.isDone) {
                        repeat(upstream.inputStream.available()) {
                            client.outputStream.write(upstream.inputStream.read())
                        }
                        Thread.sleep(1)
                    }
                    dripping.complete(Unit)
                    client.drip(upstream.inputStream::read)
                }
            }
        assertTimedOut(fetchFrom(relayPort, SHORT))
    }

    @Test
    fun `a write the server does not read ends when the fetch's time is up, and holds up no other deadline`() {
        // Each handshake on an open TLS 1.3 session asks the client for a key update of its own;
        // the server never reads the answers, and the client ends up blocked writing them.
        val floodingPort =
            listen(receiveBufferBytes = SMALL_BUFFER) { connection ->
                val tls = connection.asTlsServer()
                val until = System.nanoTime() + STALL.toNanos()
                while (System.nanoTime() < until) tls.startHandshake()
            }
        // Tens of thousands of answers fill the buffers between the two, in some 600 ms here.
        val stalled = fetchFrom(floodingPort, SHORT.multipliedBy(3))
        val meanwhile = fetchFrom(drippingHandshake(), SHORT.multipliedBy(4))
        assertTimedOut(stalled)
        assertTimedOut(meanwhile)
    }

    /** Fetches [size] bytes sent compressed, in a time that is up once it has been read [reads] times. */
    private fun fetchInflated(
        size: Int,
        reads: Long,
    ): PinnedResponse {
        val out = ByteArrayOutputStream()
        GZIPOutputStream(out).use { it.write(ByteArray(size)) }
        val compressed = out.toByteArray()
        val port =
            listen { connection ->
                connection.inputStream.read(ByteArray(REQUEST_ROOM))
                val head = "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: ${compressed.size}\r\n\r\n"
                connection.outputStream.write(head.toByteArray() + compressed)
            }
        val now = AtomicLong()
        val aSecondEachTime = { now.addAndGet(Duration.ofSeconds(1).toNanos()) }
        return pinnedGet(
            PinnedTarget(URI("http://127.0.0.1:$port/document"), listOf(loopback), "application/jwt"),
            SelfSignedTls.clientContext.socketFactory,
            connectTimeout = Duration.ofSeconds(2),
            FetchDeadline(Duration.ofSeconds(reads), aSecondEachTime),
            maxBodyBytes = INFLATED_BYTES,
        )
    }

    @Test
    fun `the time to inflate a gzip body counts against the same deadline`() {
        // Enough for the exchange, and not for a look at the time before each of 1024 blocks.
        assertThat(fetchInflated(size = 1, reads = 500).body).hasSize(1)
        assertThatThrownBy { fetchInflated(INFLATED_BYTES, reads = 500) }
            .isInstanceOf(HttpTimeoutException::class.java)
        assertThat(fetchInflated(INFLATED_BYTES, reads = 5000).body).hasSize(INFLATED_BYTES)
    }

    @Test
    fun `a socket handed over after the time is up is closed at once`() {
        val cutoff = SocketCutoff(FetchDeadline(Duration.ofMillis(1)))
        val until = System.nanoTime() + STALL.toNanos()
        while (!cutoff.happened && System.nanoTime() < until) Thread.sleep(1)
        val late = Socket()
        cutoff.watch(late)
        assertThat(late.isClosed).isTrue()
    }

    @Test
    fun `the deadline of a fetch that ended in time is not kept`() {
        repeat(MANY) { SocketCutoff(FetchDeadline(Duration.ofHours(1))).cancel() }
        assertThat(SocketCutoff.SCHEDULER.queue).hasSizeLessThan(MANY)
    }

    private companion object {
        /** The fetch's time: enough for a handshake on loopback, and a small part of [STALL]. */
        val SHORT: Duration = Duration.ofMillis(500)
        val STALL: Duration = Duration.ofSeconds(4)
        val DRIP: Duration = Duration.ofMillis(40)
        const val REQUEST_ROOM = 4096
        const val SMALL_BUFFER = 2048
        const val MANY = 1000
        const val INFLATED_BYTES = 8 * 1024 * 1024
    }
}
