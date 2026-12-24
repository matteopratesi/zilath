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

import dev.zilath.verifier.core.LookupSlotsTakenException
import dev.zilath.verifier.core.TestVectors
import dev.zilath.verifier.core.UnusableUrlException
import dev.zilath.verifier.core.loopbackFetcher
import dev.zilath.verifier.trust.FederationFixtures.ANCHOR_ID
import dev.zilath.verifier.trust.FederationFixtures.LEAF_ID
import dev.zilath.verifier.trust.FederationFixtures.anchorConfig
import dev.zilath.verifier.trust.FederationFixtures.clock
import dev.zilath.verifier.trust.FederationFixtures.inputFor
import dev.zilath.verifier.trust.FederationFixtures.offlineChain
import dev.zilath.verifier.trust.FederationFixtures.trustedKeyIds
import dev.zilath.verifier.trust.FederationFixtures.untrustedReason
import dev.zilath.verifier.trust.ScriptedFederation.Companion.configurationUrl
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Test
import java.io.IOException
import java.io.InterruptedIOException
import java.net.ConnectException
import java.net.SocketTimeoutException
import java.net.UnknownHostException
import java.net.http.HttpTimeoutException
import java.time.Duration
import javax.net.ssl.SSLHandshakeException

/**
 * With an offline fallback, which failures of a fetch are an outage, that the chain a credential
 * carries may stand in for, and which are this side's own. The issuer here was withdrawn, and
 * the anchor would say so if it were asked.
 */
class FetchFailureTest {
    private val withdrawn = ScriptedFederation.direct().withdraws(ANCHOR_ID, LEAF_ID)
    private val carried = inputFor(trustChain = offlineChain())

    @AfterEach
    fun clearInterrupt() {
        Thread.interrupted()
    }

    /** The decision when the leaf's host, or the anchor's, fails with [failure]. */
    private fun decide(
        failingHost: String,
        failure: () -> Throwable,
    ) = evaluatorOver(
        withdrawn.at(configurationUrl(failingHost)) { throw failure() },
        offlineFallback = true,
    ).evaluate(carried)

    /** As Apache HttpClient 4 names its own, which is not a [SocketTimeoutException]. */
    private class ConnectTimeoutException : InterruptedIOException("Connect to ta.example failed")

    @Test
    fun `an outage is a host that does not answer, however the fetcher says so`() {
        val outages =
            listOf(
                HttpTimeoutException("the fetch did not complete within PT10S"),
                SocketTimeoutException("Read timed out"),
                ConnectTimeoutException(),
                // OkHttp's call timeout.
                InterruptedIOException("timeout"),
                HttpTimeoutException("late").apply { initCause(InterruptedIOException("a socket's")) },
                ConnectException("Connection refused"),
                UnknownHostException("ta.example"),
                SSLHandshakeException("no trusted certificate"),
                IOException("the server answered 429"),
                IOException("the server answered 503"),
                IllegalStateException("a fetcher of the integrator's, on any error"),
            )
        for (outage in outages) {
            assertThat(trustedKeyIds(decide(ANCHOR_ID) { outage }))
                .describedAs("%s", outage)
                .containsExactly(TestVectors.issuerEcKey.keyID)
        }
    }

    @Test
    fun `a fetch refused on this side is not an outage`() {
        val refusals =
            listOf(
                LookupSlotsTakenException("refused: 16 name lookups already in progress"),
                UnusableUrlException("refused: a request longer than 8192 bytes"),
                RuntimeException("what a fetcher that wraps another throws", LookupSlotsTakenException("refused")),
            )
        for (refusal in refusals) {
            for (host in listOf(LEAF_ID, ANCHOR_ID)) {
                assertThat(untrustedReason(decide(host) { refusal }))
                    .describedAs("%s at %s", refusal, host)
                    .isEqualTo("the fetcher refused to ask for an entity configuration")
            }
        }
    }

    @Test
    fun `an interrupt is not an outage, and the caller still sees it`() {
        val interrupts =
            listOf<() -> Throwable>(
                // Thrown with the flag cleared, as the JDK does.
                { InterruptedException() },
                // With the flag set again, and whatever exception.
                { IOException("Closed by interrupt").also { Thread.currentThread().interrupt() } },
                { HttpTimeoutException("late").also { Thread.currentThread().interrupt() } },
            )
        for ((index, interrupt) in interrupts.withIndex()) {
            withdrawn.fetched.clear()
            assertThat(untrustedReason(decide(LEAF_ID, interrupt)))
                .describedAs("%d", index)
                .contains("interrupted while fetching")
            assertThat(Thread.interrupted()).describedAs("%d", index).isTrue()
            assertThat(withdrawn.fetched).containsExactly(configurationUrl(LEAF_ID))
        }
        // A fetcher that wrapped the exception and did not set the flag again, which throwing it clears.
        assertThat(untrustedReason(decide(LEAF_ID) { RuntimeException(InterruptedException()) }))
            .contains("interrupted while fetching")
        assertThat(Thread.interrupted()).isTrue()
        // This one says that a read was interrupted, not that the thread was.
        assertThat(untrustedReason(decide(LEAF_ID) { InterruptedIOException() })).contains("interrupted while fetching")
        assertThat(Thread.interrupted()).isFalse()
    }

    @Test
    fun `an error is not an outage`() {
        for (host in listOf(LEAF_ID, ANCHOR_ID)) {
            assertThat(untrustedReason(decide(host) { OutOfMemoryError("Java heap space") }))
                .isEqualTo("trust evaluation failed")
        }
        // Nor one on the thread where the library's fetcher looks a name up.
        val fetcher =
            HttpFederationFetcher(loopbackFetcher(Duration.ofSeconds(5)) { throw OutOfMemoryError("Java heap space") })
        val evaluator = FederationTrustEvaluator(anchorConfig(), fetcher, clock, offlineFallback = true)
        assertThat(untrustedReason(evaluator.evaluate(carried))).isEqualTo("trust evaluation failed")
    }
}
