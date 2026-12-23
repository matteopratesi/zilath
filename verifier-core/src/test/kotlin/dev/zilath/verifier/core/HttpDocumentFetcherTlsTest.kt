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

import com.sun.net.httpserver.HttpsConfigurator
import com.sun.net.httpserver.HttpsServer
import dev.zilath.verifier.core.SelfSignedTls.CERTIFIED_NAME
import dev.zilath.verifier.core.SelfSignedTls.clientContext
import dev.zilath.verifier.core.SelfSignedTls.serverContext
import org.assertj.core.api.Assertions.assertThat
import org.assertj.core.api.Assertions.assertThatThrownBy
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Test
import java.net.InetAddress
import java.net.InetSocketAddress
import java.time.Duration
import java.util.concurrent.ConcurrentLinkedQueue
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLHandshakeException

/**
 * The fetcher connects to the address the lookup gave, and to no other: over TLS that is
 * visible, because the names below exist in no resolver. A client that resolved the name again
 * to connect could not reach this server at all.
 */
class HttpDocumentFetcherTlsTest {
    private val requested = ConcurrentLinkedQueue<String>()
    private val resolved = ConcurrentLinkedQueue<String>()

    private val server =
        HttpsServer.create(InetSocketAddress(InetAddress.getByName(LOOPBACK), 0), 0).apply {
            httpsConfigurator = HttpsConfigurator(serverContext)
            createContext("/") { exchange ->
                requested += exchange.requestURI.path
                val body = "the document".toByteArray()
                exchange.sendResponseHeaders(200, body.size.toLong())
                exchange.responseBody.use { it.write(body) }
            }
            start()
        }

    private val port = server.address.port

    private fun fetcher(trust: SSLContext? = clientContext) =
        HttpDocumentFetcher(
            Duration.ofSeconds(2),
            Duration.ofSeconds(5),
            HttpDocumentFetcher.DEFAULT_MAX_RESPONSE_BYTES,
            destinations = HttpDocumentFetcher.Destinations.LOOPBACK,
            sslContext = trust,
            resolve = { host ->
                resolved += host
                listOf(InetAddress.getByName(LOOPBACK))
            },
        )

    @AfterEach
    fun stop() = server.stop(0)

    @Test
    fun `the connection goes to the address the lookup gave, which no other resolver knows`() {
        assertThat(fetcher().fetch("https://$CERTIFIED_NAME:$port/document")).isEqualTo("the document")
        assertThat(resolved).containsExactly(CERTIFIED_NAME)
        assertThat(requested).containsExactly("/document")
    }

    @Test
    fun `the certificate is verified against the name in the URL, not the address`() {
        assertThatThrownBy { fetcher().fetch("https://$OTHER_NAME:$port/document") }
            .isInstanceOf(SSLHandshakeException::class.java)
        assertThat(requested).isEmpty()
    }

    @Test
    fun `a certificate outside the TLS trust is refused`() {
        assertThatThrownBy { fetcher(trust = null).fetch("https://$CERTIFIED_NAME:$port/document") }
            .isInstanceOf(SSLHandshakeException::class.java)
        assertThat(requested).isEmpty()
    }

    private companion object {
        const val LOOPBACK = "127.0.0.1"
        const val OTHER_NAME = "other.zilath.invalid"
    }
}
