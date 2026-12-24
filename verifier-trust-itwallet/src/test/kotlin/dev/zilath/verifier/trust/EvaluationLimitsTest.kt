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
import com.nimbusds.jose.jwk.gen.ECKeyGenerator
import dev.zilath.verifier.core.TestVectors
import dev.zilath.verifier.trust.FederationFixtures.ANCHOR_ID
import dev.zilath.verifier.trust.FederationFixtures.INTERMEDIATE_ID
import dev.zilath.verifier.trust.FederationFixtures.LEAF_ID
import dev.zilath.verifier.trust.FederationFixtures.anchorConfig
import dev.zilath.verifier.trust.FederationFixtures.anchorConfiguration
import dev.zilath.verifier.trust.FederationFixtures.anchorKey
import dev.zilath.verifier.trust.FederationFixtures.clock
import dev.zilath.verifier.trust.FederationFixtures.inputFor
import dev.zilath.verifier.trust.FederationFixtures.intermediatedChain
import dev.zilath.verifier.trust.FederationFixtures.jwksClaim
import dev.zilath.verifier.trust.FederationFixtures.leafFederationKey
import dev.zilath.verifier.trust.FederationFixtures.offlineChain
import dev.zilath.verifier.trust.FederationFixtures.signedStatement
import dev.zilath.verifier.trust.FederationFixtures.trustedKeyIds
import dev.zilath.verifier.trust.FederationFixtures.unreachable
import dev.zilath.verifier.trust.FederationFixtures.untrustedReason
import dev.zilath.verifier.trust.ScriptedFederation.Companion.configurationUrl
import dev.zilath.verifier.trust.ScriptedFederation.Companion.statementUrl
import org.assertj.core.api.Assertions.assertThat
import org.assertj.core.api.Assertions.assertThatIllegalArgumentException
import org.junit.jupiter.api.Test
import java.time.Duration

/**
 * What one evaluation may cost, whoever wrote the credential, and that the limits neither turn a
 * genuine holder away in an outage nor let a withdrawn issuer use them up to its advantage.
 */
class EvaluationLimitsTest {
    private val issuerKid = TestVectors.issuerEcKey.keyID
    private val carried = inputFor(trustChain = offlineChain())

    /** The leaf's configuration naming [superiors]. */
    private fun leafUnder(superiors: List<String>) =
        FederationFixtures.leafConfigurationWith { claim("authority_hints", superiors) }

    /** The configuration of [entityId], a superior with a fetch endpoint, itself under [superiors]. */
    private fun superior(
        entityId: String,
        superiors: List<String> = listOf(ANCHOR_ID),
        fetchEndpoint: String = "$entityId/fetch",
    ) = ECKeyGenerator(Curve.P_256).keyID("superior").generate().let { key ->
        signedStatement(key, entityId, entityId) {
            claim("jwks", jwksClaim(key))
            claim("authority_hints", superiors)
            claim("metadata", mapOf("federation_entity" to mapOf("federation_fetch_endpoint" to fetchEndpoint)))
        }
    }

    @Test
    fun `with every host of the chain dead a genuine card is trusted in time`() {
        // The issuer's, the intermediate's and the anchor's are waited for as long as the library's
        // fetcher does, which takes all the time there is: none can be asked twice.
        val outage = ScriptedFederation()
        val card = inputFor(trustChain = intermediatedChain())
        assertThat(trustedKeyIds(evaluatorOver(outage, offlineFallback = true).evaluate(card)))
            .containsExactly(issuerKid)
        assertThat(outage.fetched)
            .containsExactly(configurationUrl(LEAF_ID), configurationUrl(ANCHOR_ID), configurationUrl(INTERMEDIATE_ID))
        assertThat(Duration.ofNanos(outage.now)).isEqualTo(DEFAULT_MAX_EVALUATION_TIME)
    }

    @Test
    fun `an issuer whose own host does not answer is trusted on its superiors' word`() {
        val federation = ScriptedFederation.direct().goesSilent(LEAF_ID)
        assertThat(trustedKeyIds(evaluatorOver(federation, offlineFallback = true).evaluate(carried)))
            .containsExactly(issuerKid)
        assertThat(federation.fetched).containsExactly(
            configurationUrl(LEAF_ID),
            configurationUrl(ANCHOR_ID),
            statementUrl(ANCHOR_ID, LEAF_ID),
        )
    }

    @Test
    fun `a withdrawn issuer cannot use up the time in which its superior would say so`() {
        val silent = ScriptedFederation.direct().withdraws(ANCHOR_ID, LEAF_ID).goesSilent(LEAF_ID)
        assertThat(untrustedReason(evaluatorOver(silent, offlineFallback = true).evaluate(carried)))
            .contains("does not publish a subordinate statement")
        // Its own configuration sends the walk to hosts of its choosing, until the time is over
        // and the anchor has not been asked.
        val wandering =
            ScriptedFederation
                .direct()
                .withdraws(ANCHOR_ID, LEAF_ID)
                .publishes(LEAF_ID, leafUnder(List(3) { "https://slow$it.example" }))
        assertThat(untrustedReason(evaluatorOver(wandering, offlineFallback = true).evaluate(carried)))
            .contains("did not complete within PT30S")
        assertThat(wandering.fetched).doesNotContain(configurationUrl(ANCHOR_ID))
    }

    @Test
    fun `no fetch starts once the time is over`() {
        val hosts = List(MANY) { "https://superior$it.example" }
        val slow = ScriptedFederation().publishes(LEAF_ID, leafUnder(hosts))
        hosts.forEach { host ->
            slow.at(configurationUrl(host), after = Duration.ofSeconds(8)) {
                throw FederationDocumentNotFoundException()
            }
        }
        assertThat(untrustedReason(evaluatorOver(slow).evaluate(inputFor()))).contains("did not complete within PT30S")
        // Started at 0, 8, 16 and 24 seconds; the last one ends two seconds past the limit.
        assertThat(slow.fetched).containsExactlyElementsOf(listOf(LEAF_ID).plus(hosts.take(4)).map(::configurationUrl))
    }

    @Test
    fun `twelve fetches at most, none of them twice, whatever the documents name`() {
        val hosts = List(MANY) { "https://superior$it.example" }
        val sprawling = ScriptedFederation().publishes(LEAF_ID, leafUnder(hosts + hosts))
        // Every one of them is under all the others, and has no statement about any.
        hosts.forEach { host ->
            sprawling.publishes(host, superior(host, hosts))
            (hosts + LEAF_ID).forEach { sprawling.withdraws(host, it) }
        }
        assertThat(untrustedReason(evaluatorOver(sprawling).evaluate(inputFor())))
            .contains("needs more than 12 documents")
        assertThat(sprawling.fetched).hasSize(12).doesNotHaveDuplicates()
    }

    @Test
    fun `the time is over for a walk that has every document too`() {
        // Entities that are each under all the others, never under the anchor, and that share one
        // fetch endpoint: few documents, and a path for every order of them.
        val hosts = List(9) { "https://superior$it.example" }
        val circling = ScriptedFederation().publishes(LEAF_ID, leafUnder(hosts))
        hosts.forEach { host ->
            circling.publishes(host, superior(host, hosts, fetchEndpoint = "https://shared.example/fetch"))
        }
        (hosts + LEAF_ID).forEach { circling.vouches("https://shared.example", it, superior(it)) }
        // A millisecond passes each time the evaluator looks at the clock.
        var looks = 0L
        val evaluator =
            FederationTrustEvaluator(
                circling,
                ChainRules(anchorConfig(), clock, maxChainLength = hosts.size + 2),
                offlineFallback = false,
                nanoTime = { Duration.ofMillis(looks++).toNanos() },
            )
        assertThat(untrustedReason(evaluator.evaluate(inputFor()))).contains("did not complete within PT30S")
        assertThat(circling.fetched).hasSize(2 * hosts.size + 2).doesNotHaveDuplicates()
    }

    @Test
    fun `a chain as long as the evaluator is told to accept is always within the fetches allowed`() {
        // Seven entities below the anchor: 15 documents.
        val ids = listOf(LEAF_ID) + List(6) { "https://int$it.example" } + ANCHOR_ID
        val keys =
            listOf(leafFederationKey) +
                List(6) { ECKeyGenerator(Curve.P_256).keyID("int$it").generate() } +
                anchorKey
        val federation =
            ScriptedFederation()
                .publishes(LEAF_ID, leafUnder(listOf(ids[1])))
                .publishes(ANCHOR_ID, anchorConfiguration())
        for (level in 1 until ids.size) {
            if (ids[level] != ANCHOR_ID) {
                federation.publishes(
                    ids[level],
                    signedStatement(keys[level], ids[level], ids[level]) {
                        claim("jwks", jwksClaim(keys[level]))
                        claim("authority_hints", listOf(ids[level + 1]))
                        claim(
                            "metadata",
                            mapOf("federation_entity" to mapOf("federation_fetch_endpoint" to "${ids[level]}/fetch")),
                        )
                    },
                )
            }
            federation.vouches(
                ids[level],
                ids[level - 1],
                signedStatement(keys[level], ids[level], ids[level - 1]) {
                    claim("jwks", jwksClaim(keys[level - 1]))
                },
            )
        }
        val decision = evaluatorOver(federation, maxChainLength = ids.size).evaluate(inputFor())
        assertThat(trustedKeyIds(decision)).containsExactly(issuerKid)
        assertThat(federation.fetched).hasSize(15)
        assertThat(untrustedReason(evaluatorOver(federation).evaluate(inputFor()))).contains("longer than 4")
    }

    @Test
    fun `the time an evaluation may take must be positive`() {
        assertThatIllegalArgumentException().isThrownBy {
            FederationTrustEvaluator(anchorConfig(), unreachable, clock, maxEvaluationTime = Duration.ZERO)
        }
    }

    private companion object {
        const val MANY = 20
    }
}
