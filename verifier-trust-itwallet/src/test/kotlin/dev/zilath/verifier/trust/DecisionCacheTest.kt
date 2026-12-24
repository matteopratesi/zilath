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

import dev.zilath.verifier.core.TrustDecision
import dev.zilath.verifier.trust.FederationFixtures.ANCHOR_ID
import dev.zilath.verifier.trust.FederationFixtures.LEAF_ID
import dev.zilath.verifier.trust.FederationFixtures.anchorConfig
import dev.zilath.verifier.trust.FederationFixtures.anchorKey
import dev.zilath.verifier.trust.FederationFixtures.anchorStatementAboutLeaf
import dev.zilath.verifier.trust.FederationFixtures.inputFor
import dev.zilath.verifier.trust.FederationFixtures.jwksClaim
import dev.zilath.verifier.trust.FederationFixtures.leafFederationKey
import dev.zilath.verifier.trust.FederationFixtures.signedStatement
import org.assertj.core.api.Assertions.assertThat
import org.assertj.core.api.Assertions.assertThatIllegalArgumentException
import org.junit.jupiter.api.Test
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.time.ZoneId
import java.time.ZoneOffset

/** The opt-in cache of trusted decisions: what it saves, and what it must never keep. */
class DecisionCacheTest {
    private class TickingClock : Clock() {
        var instant: Instant = FederationFixtures.clock.instant()

        override fun instant() = instant

        override fun getZone(): ZoneId = ZoneOffset.UTC

        override fun withZone(zone: ZoneId) = this

        fun pass(time: Duration) {
            instant += time
        }
    }

    private val clock = TickingClock()

    private fun evaluator(
        federation: ScriptedFederation,
        cacheTime: Duration = Duration.ofMinutes(5),
        offlineFallback: Boolean = false,
    ) = FederationTrustEvaluator(
        federation,
        ChainRules(anchorConfig(), clock),
        offlineFallback,
        nanoTime = { federation.now },
        decisionCacheTime = cacheTime,
    )

    private fun assertTrusted(decision: TrustDecision) =
        assertThat(decision).isInstanceOf(TrustDecision.Trusted::class.java)

    @Test
    fun `by default every evaluation asks the federation`() {
        val federation = ScriptedFederation.direct()
        val evaluator = FederationTrustEvaluator(anchorConfig(), federation, clock)
        repeat(2) { assertTrusted(evaluator.evaluate(inputFor())) }
        assertThat(federation.fetched).hasSize(6)
    }

    @Test
    fun `a trusted decision is given again, and a withdrawal is heard once the time is over`() {
        val federation = ScriptedFederation.direct()
        val evaluator = evaluator(federation)
        val first = evaluator.evaluate(inputFor())
        assertTrusted(first)
        federation.withdraws(ANCHOR_ID, LEAF_ID)

        clock.pass(Duration.ofMinutes(5).minusSeconds(1))
        assertThat(evaluator.evaluate(inputFor())).isSameAs(first)
        // Whatever chain the credential carries: under the anchor, the anchor is asked first.
        assertThat(evaluator.evaluate(inputFor(trustChain = FederationFixtures.offlineChain()))).isSameAs(first)
        assertThat(federation.fetched).hasSize(3)

        clock.pass(Duration.ofSeconds(1))
        assertThat(evaluator.evaluate(inputFor())).isInstanceOf(TrustDecision.Untrusted::class.java)
    }

    @Test
    fun `a malformed trust_chain is refused while a decision is kept`() {
        val evaluator = evaluator(ScriptedFederation.direct())
        assertTrusted(evaluator.evaluate(inputFor()))
        assertThat(evaluator.evaluate(inputFor(trustChain = listOf("junk"))))
            .isInstanceOf(TrustDecision.Untrusted::class.java)
    }

    @Test
    fun `a decision is never kept past the earliest exp of its chain`() {
        val short =
            signedStatement(anchorKey, ANCHOR_ID, LEAF_ID, expiresInSeconds = 120) {
                claim("jwks", jwksClaim(leafFederationKey))
            }
        val federation = ScriptedFederation.direct().vouches(ANCHOR_ID, LEAF_ID, short)
        val evaluator = evaluator(federation)
        assertTrusted(evaluator.evaluate(inputFor()))
        clock.pass(Duration.ofSeconds(119))
        assertTrusted(evaluator.evaluate(inputFor()))
        assertThat(federation.fetched).hasSize(3)
        clock.pass(Duration.ofSeconds(1))
        evaluator.evaluate(inputFor())
        assertThat(federation.fetched).hasSize(6)
    }

    @Test
    fun `a decision is never kept past the exp of a superior's configuration`() {
        val federation =
            ScriptedFederation.direct().publishes(
                ANCHOR_ID,
                signedStatement(anchorKey, ANCHOR_ID, ANCHOR_ID, expiresInSeconds = 60) {
                    claim("jwks", jwksClaim(anchorKey))
                    claim(
                        "metadata",
                        mapOf("federation_entity" to mapOf("federation_fetch_endpoint" to "$ANCHOR_ID/fetch")),
                    )
                },
            )
        val evaluator = evaluator(federation)
        assertTrusted(evaluator.evaluate(inputFor()))
        clock.pass(Duration.ofSeconds(59))
        assertTrusted(evaluator.evaluate(inputFor()))
        assertThat(federation.fetched).hasSize(3)
        clock.pass(Duration.ofSeconds(1))
        assertTrusted(evaluator.evaluate(inputFor()))
        assertThat(federation.fetched).hasSize(6)
    }

    @Test
    fun `the time a decision is kept for is counted from the start of its evaluation`() {
        val federation = ScriptedFederation.direct()
        // The last document takes ten seconds to come.
        federation.at(ScriptedFederation.statementUrl(ANCHOR_ID, LEAF_ID)) {
            clock.pass(Duration.ofSeconds(10))
            anchorStatementAboutLeaf()
        }
        val evaluator = evaluator(federation)
        assertTrusted(evaluator.evaluate(inputFor()))
        clock.pass(Duration.ofMinutes(5).minusSeconds(11))
        assertTrusted(evaluator.evaluate(inputFor()))
        assertThat(federation.fetched).hasSize(3)
        clock.pass(Duration.ofSeconds(1))
        assertTrusted(evaluator.evaluate(inputFor()))
        assertThat(federation.fetched).hasSize(6)
    }

    @Test
    fun `a clock set back before the evaluation gets nothing kept, and what it decides then is kept`() {
        val federation = ScriptedFederation.direct()
        val evaluator = evaluator(federation)
        val first = evaluator.evaluate(inputFor())
        assertTrusted(first)

        clock.pass(Duration.ofSeconds(-1))
        val second = evaluator.evaluate(inputFor())
        assertTrusted(second)
        assertThat(federation.fetched).hasSize(6)
        assertThat(evaluator.evaluate(inputFor())).isSameAs(second)
    }

    @Test
    fun `a slower evaluation does not overwrite what a later one decided`() {
        // By the clock the later one starts after, at the same instant, or before: it was set back.
        for (seconds in listOf(1L, 0L, -1L)) {
            val federation = ScriptedFederation.direct()
            val evaluator = evaluator(federation)
            var later: TrustDecision? = null
            val statement = ScriptedFederation.statementUrl(ANCHOR_ID, LEAF_ID)
            // While the first evaluation waits for its last document, a second one starts and ends.
            federation.at(statement) {
                federation.vouches(ANCHOR_ID, LEAF_ID, anchorStatementAboutLeaf())
                clock.pass(Duration.ofSeconds(seconds))
                later = evaluator.evaluate(inputFor())
                anchorStatementAboutLeaf()
            }
            val earlier = evaluator.evaluate(inputFor())
            assertTrusted(earlier)
            assertThat(evaluator.evaluate(inputFor())).isSameAs(later).isNotSameAs(earlier)
        }
    }

    @Test
    fun `a failure is not kept`() {
        val federation = ScriptedFederation.direct().withdraws(ANCHOR_ID, LEAF_ID)
        val evaluator = evaluator(federation)
        assertThat(evaluator.evaluate(inputFor())).isInstanceOf(TrustDecision.Untrusted::class.java)
        federation.vouches(ANCHOR_ID, LEAF_ID, anchorStatementAboutLeaf())
        assertTrusted(evaluator.evaluate(inputFor()))
    }

    @Test
    fun `a decision that used a carried document is not kept`() {
        val federation = ScriptedFederation.direct().goesSilent(LEAF_ID)
        val evaluator = evaluator(federation, offlineFallback = true)
        val carried = inputFor(trustChain = FederationFixtures.offlineChain())
        assertTrusted(evaluator.evaluate(carried))
        federation.withdraws(ANCHOR_ID, LEAF_ID)
        assertThat(evaluator.evaluate(carried)).isInstanceOf(TrustDecision.Untrusted::class.java)
    }

    @Test
    fun `under an intermediate the kept decision is given to a chain naming the same superiors`() {
        val chain = FederationFixtures.intermediatedChain()
        val federation =
            ScriptedFederation()
                .publishes(LEAF_ID, chain[0])
                .publishes(FederationFixtures.INTERMEDIATE_ID, FederationFixtures.intermediateConfiguration())
                .publishes(ANCHOR_ID, FederationFixtures.anchorConfiguration())
                .vouches(FederationFixtures.INTERMEDIATE_ID, LEAF_ID, chain[1])
                .vouches(ANCHOR_ID, FederationFixtures.INTERMEDIATE_ID, chain[2])
        val evaluator = evaluator(federation)
        repeat(2) { assertTrusted(evaluator.evaluate(inputFor(trustChain = chain))) }
        assertThat(federation.fetched).hasSize(5)
        assertTrusted(evaluator.evaluate(inputFor()))
        assertThat(federation.fetched).hasSize(10)
    }

    @Test
    fun `256 issuers are kept, the oldest making room`() {
        val federation = ScriptedFederation.direct()
        val issuers = (0..DecisionCache.MAX_DECISIONS).map { "https://issuer-$it.example" }
        issuers.forEach { id ->
            federation.publishes(
                id,
                signedStatement(leafFederationKey, id, id) {
                    claim("jwks", jwksClaim(leafFederationKey))
                    claim("authority_hints", listOf(ANCHOR_ID))
                    claim("metadata", mapOf("openid_credential_issuer" to FederationFixtures.credentialIssuerSection()))
                },
            )
            federation.vouches(
                ANCHOR_ID,
                id,
                signedStatement(anchorKey, ANCHOR_ID, id) { claim("jwks", jwksClaim(leafFederationKey)) },
            )
        }
        val evaluator = evaluator(federation)
        issuers.forEach { assertTrusted(evaluator.evaluate(inputFor(it))) }
        val fetched = federation.fetched.size
        assertTrusted(evaluator.evaluate(inputFor(issuers.last())))
        assertThat(federation.fetched).hasSize(fetched)
        assertTrusted(evaluator.evaluate(inputFor(issuers.first())))
        assertThat(federation.fetched).hasSize(fetched + 3)
    }

    @Test
    fun `the cache time is between zero and 15 minutes`() {
        for (time in listOf(Duration.ofSeconds(-1), Duration.ofMinutes(15).plusSeconds(1))) {
            assertThatIllegalArgumentException().isThrownBy { evaluator(ScriptedFederation.direct(), time) }
        }
        evaluator(ScriptedFederation.direct(), Duration.ofMinutes(15))
    }
}
