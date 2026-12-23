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

import com.nimbusds.jose.jwk.Curve
import com.nimbusds.jose.jwk.ECKey
import com.nimbusds.jose.jwk.gen.ECKeyGenerator
import com.sun.net.httpserver.HttpServer
import dev.zilath.verifier.core.InternalZilathApi
import dev.zilath.verifier.core.TestVectors
import dev.zilath.verifier.core.loopbackFetcher
import dev.zilath.verifier.trust.FederationFixtures.ANCHOR_ID
import dev.zilath.verifier.trust.FederationFixtures.INTERMEDIATE_ID
import dev.zilath.verifier.trust.FederationFixtures.LEAF_ID
import dev.zilath.verifier.trust.FederationFixtures.anchorConfig
import dev.zilath.verifier.trust.FederationFixtures.anchorKey
import dev.zilath.verifier.trust.FederationFixtures.clock
import dev.zilath.verifier.trust.FederationFixtures.encode
import dev.zilath.verifier.trust.FederationFixtures.inputFor
import dev.zilath.verifier.trust.FederationFixtures.intermediateKey
import dev.zilath.verifier.trust.FederationFixtures.intermediatedFederation
import dev.zilath.verifier.trust.FederationFixtures.jwksClaim
import dev.zilath.verifier.trust.FederationFixtures.leafFederationKey
import dev.zilath.verifier.trust.FederationFixtures.offlineChain
import dev.zilath.verifier.trust.FederationFixtures.signedStatement
import dev.zilath.verifier.trust.FederationFixtures.trustedKeyIds
import dev.zilath.verifier.trust.FederationFixtures.unreachable
import dev.zilath.verifier.trust.FederationFixtures.untrustedReason
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Test
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.UnknownHostException
import java.time.Duration
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

/**
 * Which hosts a fetcher is told the deployment depends on, and what that is for: whoever sends
 * credentials chooses the names in them, and must not be able to keep the federation's from
 * being looked up.
 */
@OptIn(InternalZilathApi::class)
class FederationHostsTest {
    /** What it was told, one line per call. */
    private class Told(
        private val served: FederationFetcher,
    ) : FederationFetcher by served,
        FederationHostsListener {
        val hosts = mutableListOf<List<Any?>>()

        override fun onFederationHosts(
            anchorId: String,
            anchorFetchEndpoint: String?,
            memberUrls: Collection<String>,
            validFor: Duration,
        ) {
            hosts += listOf(anchorId, anchorFetchEndpoint, memberUrls.toList(), validFor)
        }
    }

    @Test
    fun `the anchor's host is told from the start, the others' once their chain has validated`() {
        val fetcher = Told(intermediatedFederation())
        val evaluator = FederationTrustEvaluator(anchorConfig(), fetcher, clock)
        assertThat(fetcher.hosts).containsExactly(listOf(ANCHOR_ID, null, emptyList<String>(), Duration.ZERO))
        fetcher.hosts.clear()
        trustedKeyIds(evaluator.evaluate(inputFor()))
        assertThat(fetcher.hosts).containsExactly(
            listOf(
                ANCHOR_ID,
                "$ANCHOR_ID/fetch",
                listOf(LEAF_ID, INTERMEDIATE_ID, "$INTERMEDIATE_ID/fetch"),
                // The fixtures' statements all expire an hour from now.
                Duration.ofHours(1),
            ),
        )
    }

    @Test
    fun `no host is told from a chain that does not validate, whatever its documents name`() {
        val otherKey = ECKeyGenerator(Curve.P_256).keyID(anchorKey.keyID).generate()
        val fetcher =
            Told(intermediatedFederation(configureAnchorStatement = { claim("jwks", jwksClaim(otherKey)) }))
        val evaluator = FederationTrustEvaluator(anchorConfig(), fetcher, clock)
        fetcher.hosts.clear()
        assertThat(untrustedReason(evaluator.evaluate(inputFor()))).contains("kid")
        assertThat(fetcher.hosts).isEmpty()
    }

    @Test
    fun `in an outage the hosts of the chain a credential carries are told, and no endpoint`() {
        val fetcher = Told(unreachable)
        val evaluator = FederationTrustEvaluator(anchorConfig(), fetcher, clock, offlineFallback = true)
        fetcher.hosts.clear()
        trustedKeyIds(evaluator.evaluate(inputFor(trustChain = offlineChain())))
        assertThat(fetcher.hosts).containsExactly(listOf(ANCHOR_ID, null, listOf(LEAF_ID), Duration.ofHours(1)))
    }

    private val release = CountDownLatch(1)
    private val server = HttpServer.create(InetSocketAddress(InetAddress.getByName(LOOPBACK), 0), 0)

    /** On this machine under two names, so that each is a host of its own. */
    private val anchorId = "http://localhost:${server.address.port}"
    private val issuerId = "http://$LOOPBACK:${server.address.port}/issuer"

    /** Under the anchor, for an issuer that is not directly under it. */
    private val intermediateId = "$anchorId/intermediate"

    /** The superiors the issuer lists. */
    private var superiors = listOf(anchorId)

    /** Whether the anchor still vouches for the issuer. */
    @Volatile
    private var withdrawn = false

    private fun serve() {
        val documents =
            mapOf(
                "/issuer/.well-known/openid-federation" to { configurationOfIssuer() },
                "/.well-known/openid-federation" to { configurationOfSuperior(anchorId, anchorKey) },
                "/fetch?sub=${encode(issuerId)}" to { statementAboutIssuer().takeUnless { withdrawn } },
                "/intermediate/.well-known/openid-federation" to {
                    configurationOfSuperior(intermediateId, intermediateKey)
                },
                "/intermediate/fetch?sub=${encode(issuerId)}" to {
                    signedStatement(intermediateKey, intermediateId, issuerId) {
                        claim("jwks", jwksClaim(leafFederationKey))
                    }
                },
                "/fetch?sub=${encode(intermediateId)}" to {
                    signedStatement(anchorKey, anchorId, intermediateId) { claim("jwks", jwksClaim(intermediateKey)) }
                },
            )
        server.createContext("/") { exchange ->
            val body = documents[exchange.requestURI.toString()]?.invoke()?.toByteArray()
            exchange.use {
                it.sendResponseHeaders(if (body == null) 404 else 200, body?.size?.toLong() ?: -1)
                if (body != null) it.responseBody.write(body)
            }
        }
        server.start()
    }

    private fun configurationOfSuperior(
        entityId: String,
        key: ECKey,
    ) = signedStatement(key, entityId, entityId) {
        claim("jwks", jwksClaim(key))
        claim("authority_hints", listOf(anchorId))
        claim("metadata", mapOf("federation_entity" to mapOf("federation_fetch_endpoint" to "$entityId/fetch")))
    }

    private fun configurationOfIssuer() =
        signedStatement(leafFederationKey, issuerId, issuerId) {
            claim("jwks", jwksClaim(leafFederationKey))
            claim("authority_hints", superiors)
            claim("metadata", mapOf("openid_credential_issuer" to FederationFixtures.credentialIssuerSection()))
        }

    private fun statementAboutIssuer() =
        signedStatement(anchorKey, anchorId, issuerId) { claim("jwks", jwksClaim(leafFederationKey)) }

    @AfterEach
    fun stop() {
        release.countDown()
        server.stop(0)
    }

    /**
     * What [then] finds of an evaluator that has seen the issuer, while strangers hold every lookup
     * for a name nobody has verified.
     */
    private fun whileStrangersHoldEveryLookup(then: (FederationTrustEvaluator) -> Unit) {
        serve()
        val held = CountDownLatch(LOOKUPS)
        val fetcher =
            HttpFederationFetcher(
                loopbackFetcher(totalTimeout = Duration.ofSeconds(5)) { host ->
                    if (host == GONE) throw UnknownHostException(host)
                    if (host.endsWith(".example")) {
                        held.countDown()
                        release.await()
                    }
                    listOf(InetAddress.getByName(LOOPBACK))
                },
            )
        val anchor = TrustAnchorConfig(anchorId, listOf(anchorKey.toPublicJWK()))
        val seen = FederationTrustEvaluator(anchor, fetcher, clock, offlineFallback = true)
        assertThat(trustedKeyIds(seen.evaluate(inputFor(issuerId)))).containsExactly(TestVectors.issuerEcKey.keyID)
        val strangers = Executors.newCachedThreadPool()
        try {
            repeat(LOOKUPS) { strangers.submit { seen.evaluate(inputFor("https://slow$it.example")) } }
            assertThat(held.await(WAIT_SECONDS, TimeUnit.SECONDS)).isTrue()
            assertThat(untrustedReason(seen.evaluate(inputFor("https://one-more.example"))))
                .contains("the fetcher refused to ask")
            then(seen)
        } finally {
            strangers.shutdownNow()
        }
    }

    @Test
    fun `strangers whose hosts do not resolve turn away no issuer seen before, and revive none`() =
        whileStrangersHoldEveryLookup { seen ->
            assertThat(trustedKeyIds(seen.evaluate(inputFor(issuerId)))).containsExactly(TestVectors.issuerEcKey.keyID)
            // Withdrawn, with a card from before: the anchor is reached, and says so.
            withdrawn = true
            val card = inputFor(issuerId, trustChain = listOf(configurationOfIssuer(), statementAboutIssuer()))
            assertThat(untrustedReason(seen.evaluate(card))).contains("does not publish")
        }

    @Test
    fun `nor do they turn away an issuer that still lists first a superior that is gone from DNS`() {
        superiors = listOf("https://$GONE", intermediateId)
        whileStrangersHoldEveryLookup { seen ->
            assertThat(trustedKeyIds(seen.evaluate(inputFor(issuerId)))).containsExactly(TestVectors.issuerEcKey.keyID)
        }
    }

    private companion object {
        const val LOOPBACK = "127.0.0.1"

        /** A name DNS says at once that nobody has. */
        const val GONE = "gone.example"

        /** As many names nobody has verified as the fetcher looks up at a time. */
        const val LOOKUPS = 16
        const val WAIT_SECONDS = 10L
    }
}
