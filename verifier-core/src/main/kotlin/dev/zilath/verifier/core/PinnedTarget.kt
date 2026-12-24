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

import java.io.BufferedInputStream
import java.io.IOException
import java.io.InputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.Socket
import java.net.SocketTimeoutException
import java.net.URI
import java.net.http.HttpTimeoutException
import java.security.cert.CertificateException
import java.time.Duration
import javax.net.ssl.SSLPeerUnverifiedException
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

/**
 * Where a GET goes: [target], and the [addresses] its host was checked to resolve to; and the
 * [mediaType] of the document it asks for.
 */
internal class PinnedTarget(
    val target: URI,
    val addresses: List<InetAddress>,
    val mediaType: String,
)

/**
 * One GET of [pinned]'s URL over HTTP/1.1, connected to one of its addresses and to nothing
 * else: the name is never resolved again, so the connection goes where the addresses were
 * checked to lead. Over https the TLS session is opened for the name in the URL — its SNI,
 * and the certificate verified against it — with [tls]. The body of a 200 is read within
 * [maxBodyBytes], as received and as inflated, and any other status's is not read at all.
 *
 * All of it ends at [deadline], with an [HttpTimeoutException]: a [SocketCutoff] closes the
 * socket then. The timeout of each read is a second line only. It bounds the wait for the next
 * byte, and under TLS one read of the stream, the handshake above all, can be many of those; and
 * a write, which TLS also makes on its own, to answer a key update or to close, has none.
 */
internal fun pinnedGet(
    pinned: PinnedTarget,
    tls: SSLSocketFactory,
    connectTimeout: Duration,
    deadline: FetchDeadline,
    maxBodyBytes: Int,
): PinnedResponse {
    // Built, and bounded, before anything connects.
    val request = requestFor(pinned.target, pinned.mediaType)
    val cutoff = SocketCutoff(deadline)
    try {
        return connect(pinned, tls, connectTimeout, deadline, cutoff).use { socket ->
            socket.getOutputStream().apply {
                write(request)
                flush()
            }
            val input = BufferedInputStream(DeadlineInput(socket, deadline))
            Http1ResponseReader(input, maxBodyBytes) { deadline.remaining() }.read()
        }
    } catch (failure: IOException) {
        throw if (cutoff.happened) deadline.exceeded(failure) else failure
    } finally {
        // Not before the socket is closed: closing TLS writes to the peer, which may not be reading.
        cutoff.cancel()
    }
}

/**
 * The request: a GET that says who asks and for what, admitting a document served as any
 * other type, that asks for the body as it is, and for the connection to close after.
 *
 * At most [MAX_REQUEST_BYTES], and every socket's send buffer holds [SEND_BUFFER_BYTES]: the
 * request is written into the buffer whole, so writing it does not block on a peer that stops
 * reading.
 */
private fun requestFor(
    target: URI,
    mediaType: String,
): ByteArray {
    // java.net.URI accepts non-ASCII characters in a path or a query; the request line
    // carries them percent-encoded as UTF-8, as the URI's ASCII form writes them.
    val ascii = URI(target.toASCIIString())
    val requestTarget = (ascii.rawPath?.ifEmpty { null } ?: "/") + (ascii.rawQuery?.let { "?$it" } ?: "")
    val host = if (target.port == -1) target.host else "${target.host}:${target.port}"
    // java.net.URI refuses whitespace and control characters, so none can reach the request
    // line; the check keeps that true whatever produced the URI.
    val unwritable = "$requestTarget$host".any { it.isWhitespace() || it.isISOControl() }
    if (unwritable || mediaType.any { it.isISOControl() }) {
        throw UnusableUrlException("refused: the URL cannot be written into a request")
    }
    val request =
        (
            "GET $requestTarget HTTP/1.1\r\n" +
                "Host: $host\r\n" +
                "User-Agent: zilath\r\n" +
                "Accept: $mediaType, */*;q=0.1\r\n" +
                "Accept-Encoding: identity\r\n" +
                "Connection: close\r\n" +
                "\r\n"
        ).toByteArray(Charsets.US_ASCII)
    if (request.size > MAX_REQUEST_BYTES) throw requestTooLong()
    return request
}

internal fun requestTooLong() = UnusableUrlException("refused: a request longer than $MAX_REQUEST_BYTES bytes")

/**
 * A socket to the first of [pinned]'s addresses to try ([addressesToTry]) that accepts within
 * [connectTimeout] — and within [deadline] — with TLS on it when the URL is https. A refused
 * certificate ends the attempts: the next address would answer for the same name. [cutoff]
 * has each one before it connects.
 */
private fun connect(
    pinned: PinnedTarget,
    tls: SSLSocketFactory,
    connectTimeout: Duration,
    deadline: FetchDeadline,
    cutoff: SocketCutoff,
): Socket {
    val target = pinned.target
    val port =
        when {
            target.port != -1 -> target.port
            target.scheme == "https" -> HTTPS_PORT
            else -> HTTP_PORT
        }
    var failure: IOException? = null
    for (address in addressesToTry(pinned.addresses)) {
        val timeout =
            minOf(connectTimeout.toMillis(), deadline.remaining().toMillis())
                .coerceIn(1L, Int.MAX_VALUE.toLong())
                .toInt()
        // Proxy.NO_PROXY: a SOCKS proxy the JVM is configured with would otherwise carry it.
        val socket = Socket(Proxy.NO_PROXY).apply { sendBufferSize = SEND_BUFFER_BYTES }
        var opened: Socket? = null
        try {
            cutoff.watch(socket)
            socket.connect(InetSocketAddress(address, port), timeout)
            opened = if (target.scheme == "https") secured(socket, target, port, tls, deadline) else socket
        } catch (refused: IOException) {
            if (isCertificateFailure(refused)) throw refused
            failure?.addSuppressed(refused) ?: run { failure = refused }
        } finally {
            // Closed on every path that does not hand it over, an unexpected exception included.
            if (opened == null) socket.close()
        }
        if (opened != null) return opened
    }
    throw failure ?: IOException("no address to connect to")
}

/**
 * The addresses of [addresses] a fetch tries, in their order: the first [MAX_ADDRESSES_TRIED],
 * the last of them giving way to the first of the other family when they are all of one.
 */
internal fun addressesToTry(addresses: List<InetAddress>): List<InetAddress> {
    val first = addresses.take(MAX_ADDRESSES_TRIED)
    val family = first.firstOrNull()?.javaClass
    val other = addresses.firstOrNull { it.javaClass != family }
    return if (other == null || other in first) first else first.dropLast(1) + other
}

private fun isCertificateFailure(failure: IOException): Boolean =
    failure is SSLPeerUnverifiedException ||
        generateSequence<Throwable>(failure) { it.cause }.any { it is CertificateException }

/** [plain] under TLS for the name in [target], the certificate verified against that name. */
private fun secured(
    plain: Socket,
    target: URI,
    port: Int,
    tls: SSLSocketFactory,
    deadline: FetchDeadline,
): Socket {
    val created = tls.createSocket(plain, target.host.removeSurrounding("[", "]"), port, true)
    val secure =
        created as? SSLSocket ?: run {
            created.close()
            throw IOException("the TLS socket factory returned a socket without TLS")
        }
    var ready = false
    try {
        secure.sslParameters = secure.sslParameters.apply { endpointIdentificationAlgorithm = "HTTPS" }
        secure.soTimeout = deadline.remainingMillis()
        secure.startHandshake()
        ready = true
    } catch (late: SocketTimeoutException) {
        throw deadline.exceeded(late)
    } finally {
        if (!ready) secure.close()
    }
    return secure
}

/** The socket's input, the wait for each byte bounded by what is left of [deadline]. */
private class DeadlineInput(
    private val socket: Socket,
    private val deadline: FetchDeadline,
) : InputStream() {
    private val input = socket.getInputStream()

    override fun read(): Int = timed { input.read() }

    override fun read(
        buffer: ByteArray,
        offset: Int,
        length: Int,
    ): Int = timed { input.read(buffer, offset, length) }

    private inline fun timed(read: () -> Int): Int {
        socket.soTimeout = deadline.remainingMillis()
        return try {
            read()
        } catch (late: SocketTimeoutException) {
            throw deadline.exceeded(late)
        }
    }
}

private const val HTTP_PORT = 80
private const val HTTPS_PORT = 443

/** So that a host behind many addresses is not tried one by one until the time is up. */
private const val MAX_ADDRESSES_TRIED = 4

/** Far more than a federation or status list URL needs, and far less than [SEND_BUFFER_BYTES]. */
internal const val MAX_REQUEST_BYTES = 8 * 1024

/** Room for a whole request, TLS record overhead included, in the socket's send buffer. */
private const val SEND_BUFFER_BYTES = 32 * 1024
