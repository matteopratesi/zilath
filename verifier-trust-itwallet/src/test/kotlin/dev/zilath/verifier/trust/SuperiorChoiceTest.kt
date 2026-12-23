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
import dev.zilath.verifier.core.LookupSlotsTakenException
import dev.zilath.verifier.core.TestVectors
import dev.zilath.verifier.core.UnusableUrlException
import dev.zilath.verifier.trust.FederationFixtures.ANCHOR_ID
import dev.zilath.verifier.trust.FederationFixtures.INTERMEDIATE_ID
import dev.zilath.verifier.trust.FederationFixtures.LEAF_ID
import dev.zilath.verifier.trust.FederationFixtures.anchorKey
import dev.zilath.verifier.trust.FederationFixtures.anchorStatementAboutLeaf
import dev.zilath.verifier.trust.FederationFixtures.inputFor
import dev.zilath.verifier.trust.FederationFixtures.intermediateConfiguration
import dev.zilath.verifier.trust.FederationFixtures.intermediateKey
import dev.zilath.verifier.trust.FederationFixtures.intermediatedChain
import dev.zilath.verifier.trust.FederationFixtures.jwksClaim
import dev.zilath.verifier.trust.FederationFixtures.leafConfiguration
import dev.zilath.verifier.trust.FederationFixtures.leafFederationKey
import dev.zilath.verifier.trust.FederationFixtures.offlineChain
import dev.zilath.verifier.trust.FederationFixtures.signedStatement
import dev.zilath.verifier.trust.FederationFixtures.trustedKeyIds
import dev.zilath.verifier.trust.FederationFixtures.untrustedReason
import dev.zilath.verifier.trust.ScriptedFederation.Companion.configurationUrl
import dev.zilath.verifier.trust.ScriptedFederation.Companion.statementUrl
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test

/**
 * An entity may have several superiors, and lists them in an order that says nothing: the
 * issuer is trusted when any of them leads to the anchor, and which are tried, and when the
 * evaluator settles for the chain a credential carries, never helps an issuer that was withdrawn.
 */
class SuperiorChoiceTest {
    private val issuerKid = TestVectors.issuerEcKey.keyID

    /** The leaf under both the anchor and the intermediate, which is under the anchor. */
    private val federation =
        ScriptedFederation
            .direct()
            .publishes(INTERMEDIATE_ID, intermediateConfiguration())
            .vouches(INTERMEDIATE_ID, LEAF_ID, intermediatedChain()[1])
            .vouches(ANCHOR_ID, INTERMEDIATE_ID, intermediatedChain()[2])

    private fun leafLists(vararg superiors: String) =
        federation.publishes(
            LEAF_ID,
            FederationFixtures.leafConfigurationWith { claim("authority_hints", superiors.toList()) },
        )

    private fun decide(
        trustChain: List<String> = emptyList(),
        offlineFallback: Boolean = false,
    ) = evaluatorOver(federation, offlineFallback).evaluate(inputFor(trustChain = trustChain))

    @Test
    fun `the anchor is asked first wherever the leaf lists it`() {
        leafLists(OTHER_ANCHOR, INTERMEDIATE_ID, ANCHOR_ID)
        assertThat(trustedKeyIds(decide(intermediatedChain()))).containsExactly(issuerKid)
        assertThat(federation.fetched).containsExactly(
            configurationUrl(LEAF_ID),
            configurationUrl(ANCHOR_ID),
            statementUrl(ANCHOR_ID, LEAF_ID),
        )
    }

    /** Makes [entityId] a member with a key of the intermediate's, under [superiors] and vouching for [subjects]. */
    private fun member(
        entityId: String,
        superiors: List<String>,
        subjects: List<String> = emptyList(),
    ) {
        val configuration =
            signedStatement(intermediateKey, entityId, entityId) {
                claim("jwks", jwksClaim(intermediateKey))
                claim("authority_hints", superiors)
                claim("metadata", mapOf("federation_entity" to mapOf("federation_fetch_endpoint" to "$entityId/fetch")))
            }
        federation.publishes(entityId, configuration)
        subjects.forEach { subject ->
            val key = if (subject == LEAF_ID) leafFederationKey else intermediateKey
            federation.vouches(
                entityId,
                subject,
                signedStatement(intermediateKey, entityId, subject) { claim("jwks", jwksClaim(key)) },
            )
        }
    }

    @Test
    fun `a superior that does not answer, does not know the leaf or leads elsewhere gives way to the next`() {
        // Another federation's anchor: it vouches for the leaf and is under nobody.
        member(OTHER_ANCHOR, superiors = emptyList(), subjects = listOf(LEAF_ID))
        member(FORMER, superiors = listOf(ANCHOR_ID))
        federation.withdraws(FORMER, LEAF_ID)
        for (first in listOf(DEAD, FORMER, OTHER_ANCHOR, "not an entity id")) {
            leafLists(first, INTERMEDIATE_ID)
            assertThat(trustedKeyIds(decide())).describedAs(first).containsExactly(issuerKid)
        }
    }

    @Test
    fun `an entity that was a dead end on one path may be on the one that leads to the anchor`() {
        // Both are under the same entity, which has withdrawn the first and vouches for the second.
        leafLists(FORMER, INTERMEDIATE_ID)
        member(FORMER, superiors = listOf(SHARED), subjects = listOf(LEAF_ID))
        member(INTERMEDIATE_ID, superiors = listOf(SHARED), subjects = listOf(LEAF_ID))
        member(SHARED, superiors = listOf(ANCHOR_ID), subjects = listOf(INTERMEDIATE_ID))
        federation.withdraws(SHARED, FORMER)
        federation.vouches(
            ANCHOR_ID,
            SHARED,
            signedStatement(anchorKey, ANCHOR_ID, SHARED) { claim("jwks", jwksClaim(intermediateKey)) },
        )
        assertThat(trustedKeyIds(decide())).containsExactly(issuerKid)
        assertThat(federation.fetched).doesNotHaveDuplicates()
    }

    /** What the anchor says of the leaf, attesting [key]. */
    private fun anchorAboutLeaf(
        key: ECKey = leafFederationKey,
        expiresInSeconds: Long = HOUR,
    ) = signedStatement(anchorKey, ANCHOR_ID, LEAF_ID, expiresInSeconds = expiresInSeconds) {
        claim("jwks", jwksClaim(key))
    }

    @Test
    fun `a superior through which the chain does not validate gives way to the next`() {
        // The leaf has changed its federation key. The intermediate attests the new one; the
        // anchor, which is asked first, still says what it said before, or has let it expire.
        val newKey = ECKeyGenerator(Curve.P_256).keyID("leaf-fed-new").generate()
        val leaf =
            signedStatement(newKey, LEAF_ID, LEAF_ID) {
                claim("jwks", jwksClaim(newKey))
                claim("authority_hints", listOf(INTERMEDIATE_ID, ANCHOR_ID))
                claim("metadata", mapOf("openid_credential_issuer" to FederationFixtures.credentialIssuerSection()))
            }
        val aboutLeaf =
            signedStatement(intermediateKey, INTERMEDIATE_ID, LEAF_ID) { claim("jwks", jwksClaim(newKey)) }
        federation.publishes(LEAF_ID, leaf).vouches(INTERMEDIATE_ID, LEAF_ID, aboutLeaf)
        val card = listOf(leaf, aboutLeaf, intermediatedChain()[2])
        for (behind in listOf(anchorAboutLeaf(), anchorAboutLeaf(newKey, expiresInSeconds = -120))) {
            federation.vouches(ANCHOR_ID, LEAF_ID, behind)
            for (offlineFallback in listOf(false, true)) {
                for (trustChain in listOf(emptyList(), card)) {
                    assertThat(trustedKeyIds(decide(trustChain, offlineFallback))).containsExactly(issuerKid)
                }
            }
        }
    }

    @Test
    fun `an issuer no superior makes a valid chain for is refused for what the first of them said`() {
        leafLists(INTERMEDIATE_ID, ANCHOR_ID)
        federation.vouches(ANCHOR_ID, LEAF_ID, anchorAboutLeaf(expiresInSeconds = -120))
        federation.withdraws(INTERMEDIATE_ID, LEAF_ID)
        for (offlineFallback in listOf(false, true)) {
            assertThat(untrustedReason(decide(intermediatedChain(), offlineFallback))).contains("expired")
        }
        assertThat(federation.fetched).contains(statementUrl(INTERMEDIATE_ID, LEAF_ID))
    }

    @Test
    fun `with offline fallback a path that does not validate leaves the decision to the superiors that answer`() {
        // The anchor's direct statement has expired and the intermediate is down: the card's own
        // path is refreshed, on which the anchor vouches for the intermediate.
        leafLists(ANCHOR_ID, INTERMEDIATE_ID)
        federation.vouches(ANCHOR_ID, LEAF_ID, anchorAboutLeaf(expiresInSeconds = -120)).goesSilent(INTERMEDIATE_ID)
        assertThat(trustedKeyIds(decide(intermediatedChain(), offlineFallback = true))).containsExactly(issuerKid)
        // Until it no longer does.
        federation.withdraws(ANCHOR_ID, INTERMEDIATE_ID)
        assertThat(untrustedReason(decide(intermediatedChain(), offlineFallback = true)))
            .contains("does not publish a subordinate statement")
        // And a card whose path is the one that does not validate is not revived by its copy.
        assertThat(untrustedReason(decide(offlineChain(), offlineFallback = true))).contains("expired")
    }

    @Test
    fun `with the anchor silent or refused, or its configuration not its own, no other superior is asked`() {
        leafLists(ANCHOR_ID, INTERMEDIATE_ID)
        federation.goesSilent(ANCHOR_ID)
        assertThat(untrustedReason(decide())).contains("cannot fetch an entity configuration")
        assertThat(federation.fetched).containsExactly(configurationUrl(LEAF_ID), configurationUrl(ANCHOR_ID))
        federation.fetched.clear()
        val impostor = ECKeyGenerator(Curve.P_256).keyID(anchorKey.keyID).generate()
        federation.publishes(ANCHOR_ID, signedStatement(impostor, ANCHOR_ID, ANCHOR_ID))
        assertThat(untrustedReason(decide())).contains("does not verify with the configured keys")
        assertThat(federation.fetched).containsExactly(configurationUrl(LEAF_ID), configurationUrl(ANCHOR_ID))
        federation.fetched.clear()
        federation.at(configurationUrl(ANCHOR_ID)) { throw LookupSlotsTakenException("refused") }
        assertThat(untrustedReason(decide(offlineChain(), offlineFallback = true))).contains("refused to ask")
        assertThat(federation.fetched).containsExactly(configurationUrl(LEAF_ID), configurationUrl(ANCHOR_ID))
    }

    @Test
    fun `with offline fallback an issuer that moved under another superior is trusted while the federation answers`() {
        // The card was issued under the intermediate; the leaf has been under the anchor since.
        leafLists(ANCHOR_ID)
        federation.withdraws(INTERMEDIATE_ID, LEAF_ID)
        for (offlineFallback in listOf(false, true)) {
            assertThat(trustedKeyIds(decide(intermediatedChain(), offlineFallback)))
                .describedAs("offline fallback %s", offlineFallback)
                .containsExactly(issuerKid)
        }
    }

    @Test
    fun `with offline fallback a path that could not be asked leaves the decision to the carried chain's superiors`() {
        // The only superior the leaf lists now is down; the intermediate the card was issued
        // under is up, and still vouches for the leaf, but the leaf no longer lists it.
        leafLists(DEAD)
        assertThat(untrustedReason(decide(intermediatedChain(), offlineFallback = true)))
            .contains("not among its authority_hints")
        // Both listed, the intermediate itself down: its statement is the carried one, the
        // anchor's about it is today's.
        leafLists(DEAD, INTERMEDIATE_ID)
        federation.goesSilent(INTERMEDIATE_ID)
        federation.at(configurationUrl(DEAD)) { throw java.io.IOException("connection refused") }
        assertThat(trustedKeyIds(decide(intermediatedChain(), offlineFallback = true))).containsExactly(issuerKid)
    }

    @Test
    fun `with offline fallback a superior that is silent counts, whichever was asked before it and said no`() {
        // The leaf still lists the anchor, which no longer vouches for it directly; the
        // intermediate it is under, as the card says, is down.
        leafLists(ANCHOR_ID, INTERMEDIATE_ID)
        federation.withdraws(ANCHOR_ID, LEAF_ID).goesSilent(INTERMEDIATE_ID)
        assertThat(trustedKeyIds(decide(intermediatedChain(), offlineFallback = true))).containsExactly(issuerKid)
    }

    @Test
    fun `a superior the fetcher refuses to ask gives way to the next, and never to the carried chain`() {
        for (refusal in listOf(LookupSlotsTakenException("refused"), UnusableUrlException("refused"))) {
            federation.at(configurationUrl(DEAD)) { throw refusal }
            leafLists(DEAD, INTERMEDIATE_ID)
            federation
                .publishes(INTERMEDIATE_ID, intermediateConfiguration())
                .vouches(INTERMEDIATE_ID, LEAF_ID, intermediatedChain()[1])
            assertThat(trustedKeyIds(decide())).describedAs("%s", refusal).containsExactly(issuerKid)
            // The other superior is silent, which without the refusal would be an outage. The
            // carried chain's superior is asked first: the refusal comes after the silence with
            // one of these cards, and before it with the other.
            federation.goesSilent(INTERMEDIATE_ID)
            for (card in listOf(intermediatedChain(), offlineChain())) {
                assertThat(untrustedReason(decide(card, offlineFallback = true)))
                    .describedAs("%s", refusal)
                    .contains("the fetcher refused to ask")
            }
        }
    }

    @Test
    fun `a superior of the carried chain the fetcher refuses to ask is not answered for by its copy`() {
        // The issuer is silent, so the chain is refreshed, and the intermediate has withdrawn it.
        federation.goesSilent(LEAF_ID).withdraws(INTERMEDIATE_ID, LEAF_ID)
        federation.at(configurationUrl(INTERMEDIATE_ID)) { throw LookupSlotsTakenException("refused") }
        assertThat(untrustedReason(decide(intermediatedChain(), offlineFallback = true)))
            .contains("the fetcher refused to ask")
    }

    @Test
    fun `with offline fallback the superiors are asked from the anchor down`() {
        // The issuer and the intermediate are silent, which takes all the time there is: the
        // anchor, which answers at once, has to be asked before the intermediate is.
        leafLists(INTERMEDIATE_ID)
        federation.goesSilent(LEAF_ID).goesSilent(INTERMEDIATE_ID)
        assertThat(trustedKeyIds(decide(intermediatedChain(), offlineFallback = true))).containsExactly(issuerKid)
        assertThat(federation.fetched).containsExactly(
            configurationUrl(LEAF_ID),
            configurationUrl(ANCHOR_ID),
            statementUrl(ANCHOR_ID, INTERMEDIATE_ID),
            configurationUrl(INTERMEDIATE_ID),
        )
    }

    @Test
    fun `an issuer a reachable superior has withdrawn is not trusted for listing one that is not`() {
        for (withdrawnBy in listOf(INTERMEDIATE_ID to LEAF_ID, ANCHOR_ID to INTERMEDIATE_ID)) {
            leafLists(INTERMEDIATE_ID, DEAD)
            val (superior, subject) = withdrawnBy
            federation.withdraws(superior, subject)
            assertThat(untrustedReason(decide(intermediatedChain(), offlineFallback = true)))
                .describedAs("%s about %s", superior, subject)
                .contains("does not publish a subordinate statement")
            federation.vouches(INTERMEDIATE_ID, LEAF_ID, intermediatedChain()[1])
        }
        // Directly under the anchor, which answers.
        leafLists(ANCHOR_ID, DEAD)
        federation.withdraws(ANCHOR_ID, LEAF_ID)
        assertThat(untrustedReason(decide(offlineChain(), offlineFallback = true)))
            .contains("does not publish a subordinate statement")
        // The control: the same card, the statement still served.
        federation.vouches(ANCHOR_ID, LEAF_ID, anchorStatementAboutLeaf())
        assertThat(trustedKeyIds(decide(listOf(leafConfiguration(), anchorStatementAboutLeaf()), true)))
            .containsExactly(issuerKid)
    }

    private companion object {
        const val DEAD = "https://down.example"
        const val FORMER = "https://former.example"
        const val OTHER_ANCHOR = "https://other-ta.example"
        const val SHARED = "https://shared.example"
        const val HOUR = 3_600L
    }
}
