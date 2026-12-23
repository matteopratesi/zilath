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
import dev.zilath.verifier.core.TestVectors
import dev.zilath.verifier.trust.FederationFixtures.ANCHOR_ID
import dev.zilath.verifier.trust.FederationFixtures.INTERMEDIATE_ID
import dev.zilath.verifier.trust.FederationFixtures.LEAF_ID
import dev.zilath.verifier.trust.FederationFixtures.anchorConfiguration
import dev.zilath.verifier.trust.FederationFixtures.anchorKey
import dev.zilath.verifier.trust.FederationFixtures.inputFor
import dev.zilath.verifier.trust.FederationFixtures.intermediateConfiguration
import dev.zilath.verifier.trust.FederationFixtures.intermediateKey
import dev.zilath.verifier.trust.FederationFixtures.jwksClaim
import dev.zilath.verifier.trust.FederationFixtures.leafFederationKey
import dev.zilath.verifier.trust.FederationFixtures.signedStatement
import dev.zilath.verifier.trust.FederationFixtures.trustedKeyIds
import dev.zilath.verifier.trust.FederationFixtures.untrustedReason
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test

/**
 * With an offline fallback and the issuer's own host down, whose word is taken for its
 * configuration: the one that host served last, or the one the credential carries.
 */
class RememberedConfigurationTest {
    private val current = TestVectors.issuerEcKey
    private val rotatedOut = ECKeyGenerator(Curve.P_256).keyID("rotated-out").generate()
    private val rotatedIn = ECKeyGenerator(Curve.P_256).keyID("rotated-in").generate()
    private val newFederationKey = ECKeyGenerator(Curve.P_256).keyID("leaf-fed-new").generate()

    private val federation = ScriptedFederation.direct().publishes(LEAF_ID, leaf(current))
    private val evaluator = evaluatorOver(federation, offlineFallback = true)

    /** The leaf's configuration with one credential key, issued [issuedAt] seconds from now. */
    private fun leaf(
        credentialKey: ECKey,
        issuedAt: Long = NOW,
        superior: String = ANCHOR_ID,
        federationKey: ECKey = leafFederationKey,
        expiresIn: Long = YEAR,
    ) = signedStatement(
        federationKey,
        LEAF_ID,
        LEAF_ID,
        expiresInSeconds = expiresIn,
        issuedAtOffsetSeconds = issuedAt,
    ) {
        claim("jwks", jwksClaim(federationKey))
        claim("authority_hints", listOf(superior))
        val issuer = FederationFixtures.credentialIssuerSection("jwks" to jwksClaim(credentialKey))
        claim("metadata", mapOf("openid_credential_issuer" to issuer))
    }

    /** What the anchor says of [subject], attesting [key]. */
    private fun anchorAbout(
        subject: String = LEAF_ID,
        key: ECKey = leafFederationKey,
    ) = signedStatement(anchorKey, ANCHOR_ID, subject) { claim("jwks", jwksClaim(key)) }

    /** The issuer is seen once with everything up, and then its own host goes down. */
    private fun seenThenDown() {
        assertThat(trustedKeyIds(evaluator.evaluate(inputFor()))).containsExactly(current.keyID)
        federation.goesSilent(LEAF_ID)
    }

    private fun decide(vararg chain: String) = evaluator.evaluate(inputFor(trustChain = chain.toList()))

    @Test
    fun `a credential key the issuer has rotated out does not come back with an old card`() {
        val oldCard = arrayOf(leaf(rotatedOut, issuedAt = NOW - DAY), anchorAbout())
        // Nothing seen yet: the carried configuration is all there is.
        federation.goesSilent(LEAF_ID)
        assertThat(trustedKeyIds(decide(*oldCard))).containsExactly("rotated-out")
        federation.publishes(LEAF_ID, leaf(current))
        seenThenDown()
        assertThat(trustedKeyIds(decide(*oldCard))).containsExactly(current.keyID)
        // Remembered by the evaluator that saw it, and by no other.
        assertThat(
            trustedKeyIds(
                evaluatorOver(federation, offlineFallback = true).evaluate(inputFor(trustChain = oldCard.toList())),
            ),
        ).containsExactly("rotated-out")
    }

    @Test
    fun `an older configuration that comes later does not replace the one remembered`() {
        assertThat(trustedKeyIds(evaluator.evaluate(inputFor()))).containsExactly(current.keyID)
        // One machine behind the issuer's host is behind the others too. What the host serves
        // decides while it answers.
        federation.publishes(LEAF_ID, leaf(rotatedOut, issuedAt = NOW - DAY))
        assertThat(trustedKeyIds(evaluator.evaluate(inputFor()))).containsExactly("rotated-out")
        federation.goesSilent(LEAF_ID)
        val oldCard = arrayOf(leaf(rotatedOut, issuedAt = NOW - DAY), anchorAbout())
        assertThat(trustedKeyIds(decide(*oldCard))).containsExactly(current.keyID)
        // A later one does.
        federation.publishes(LEAF_ID, leaf(rotatedIn, issuedAt = NOW + 60))
        assertThat(trustedKeyIds(evaluator.evaluate(inputFor()))).containsExactly("rotated-in")
        federation.goesSilent(LEAF_ID)
        assertThat(trustedKeyIds(decide(*oldCard))).containsExactly("rotated-in")
    }

    @Test
    fun `another member of the federation cannot write the configuration of an issuer that is down`() {
        // The intermediate is genuine; the leaf is not under it, and it says so with a leaf
        // configuration of its own making, the later of the two.
        federation
            .publishes(INTERMEDIATE_ID, intermediateConfiguration())
            .vouches(ANCHOR_ID, INTERMEDIATE_ID, anchorAbout(INTERMEDIATE_ID, intermediateKey))
        val aboutLeaf =
            signedStatement(intermediateKey, INTERMEDIATE_ID, LEAF_ID) {
                claim("jwks", jwksClaim(newFederationKey))
            }
        federation.vouches(INTERMEDIATE_ID, LEAF_ID, aboutLeaf)
        seenThenDown()
        val forged = leaf(rotatedIn, NOW + 60, superior = INTERMEDIATE_ID, federationKey = newFederationKey)
        assertThat(untrustedReason(decide(forged, aboutLeaf, anchorAbout(INTERMEDIATE_ID, intermediateKey))))
            .contains("not among its authority_hints")
    }

    @Test
    fun `a card issued after the issuer rotated a key is trusted while the issuer is down`() {
        seenThenDown()
        // The credential key: same superior, same federation key.
        assertThat(trustedKeyIds(decide(leaf(rotatedIn, NOW + 60), anchorAbout()))).containsExactly("rotated-in")
        // The federation key: the superior attests the new one.
        federation.vouches(ANCHOR_ID, LEAF_ID, anchorAbout(key = newFederationKey))
        val rolled = leaf(rotatedIn, NOW + 60, federationKey = newFederationKey)
        assertThat(trustedKeyIds(decide(rolled, anchorAbout(key = newFederationKey)))).containsExactly("rotated-in")
    }

    @Test
    fun `a card from before the issuer changed its federation key waits for the superior in a total outage`() {
        val card = arrayOf(leaf(current, issuedAt = NOW - DAY), anchorAbout())
        val rolled = leaf(current, federationKey = newFederationKey)
        federation.publishes(LEAF_ID, rolled).vouches(ANCHOR_ID, LEAF_ID, anchorAbout(key = newFederationKey))
        assertThat(trustedKeyIds(decide(*card))).containsExactly(current.keyID)
        federation.goesSilent(LEAF_ID).goesSilent(ANCHOR_ID)
        assertThat(untrustedReason(decide(*card))).contains("kid")
        // The issuer's host alone changes nothing: the statement the card carries is still the old one.
        federation.publishes(LEAF_ID, rolled)
        assertThat(untrustedReason(decide(*card))).contains("kid")
        // The superior alone is enough.
        federation
            .goesSilent(LEAF_ID)
            .publishes(ANCHOR_ID, anchorConfiguration())
            .vouches(ANCHOR_ID, LEAF_ID, anchorAbout(key = newFederationKey))
        assertThat(trustedKeyIds(decide(*card))).containsExactly(current.keyID)
    }

    @Test
    fun `a card issued after the issuer moved is trusted for the federation key it kept`() {
        federation
            .publishes(INTERMEDIATE_ID, intermediateConfiguration())
            .vouches(ANCHOR_ID, INTERMEDIATE_ID, anchorAbout(INTERMEDIATE_ID, intermediateKey))
        val aboutLeaf =
            signedStatement(intermediateKey, INTERMEDIATE_ID, LEAF_ID) {
                claim("jwks", jwksClaim(leafFederationKey))
            }
        federation.vouches(INTERMEDIATE_ID, LEAF_ID, aboutLeaf)
        seenThenDown()
        val moved = leaf(rotatedIn, NOW + 60, superior = INTERMEDIATE_ID)
        assertThat(trustedKeyIds(decide(moved, aboutLeaf, anchorAbout(INTERMEDIATE_ID, intermediateKey))))
            .containsExactly("rotated-in")
    }

    @Test
    fun `a remembered configuration that has expired gives way to the carried one`() {
        // Expired by less than the clock tolerance when it was seen, by more a moment later.
        val clock = MovingClock(TestVectors.NOW)
        val rules = ChainRules(FederationFixtures.anchorConfig(), clock)
        val evaluator = FederationTrustEvaluator(federation, rules, offlineFallback = true, nanoTime = { 0 })
        federation.publishes(LEAF_ID, leaf(current, expiresIn = 1))
        assertThat(trustedKeyIds(evaluator.evaluate(inputFor()))).containsExactly(current.keyID)
        federation.goesSilent(LEAF_ID)
        val card = inputFor(trustChain = listOf(leaf(rotatedOut, issuedAt = NOW - DAY), anchorAbout()))
        assertThat(trustedKeyIds(evaluator.evaluate(card))).containsExactly(current.keyID)
        clock.now = TestVectors.NOW.plusSeconds(120)
        assertThat(trustedKeyIds(evaluator.evaluate(card))).containsExactly("rotated-out")
    }

    @Test
    fun `a configuration is remembered only from a chain that validated`() {
        // The issuer's host serves a configuration whose signature the anchor's statement does
        // not vouch for: whatever it is, it is not what the federation knows.
        federation.publishes(LEAF_ID, leaf(rotatedIn, NOW + 60, federationKey = newFederationKey))
        assertThat(untrustedReason(evaluator.evaluate(inputFor()))).contains("kid")
        federation.goesSilent(LEAF_ID)
        assertThat(trustedKeyIds(decide(leaf(current), anchorAbout()))).containsExactly(current.keyID)
    }

    @Test
    fun `what is remembered is bounded in number and in size`() {
        fun configurationOf(
            entityId: String,
            padding: Int = 0,
        ) = parseStatement(
            signedStatement(leafFederationKey, entityId, entityId) { claim("padding", "x".repeat(padding)) },
        )
        val memory = LeafMemory()
        repeat(LeafMemory.MAX_CONFIGURATIONS) { memory.remember(configurationOf("https://issuer$it.example")) }
        memory.remember(configurationOf("https://issuer0.example"))
        memory.remember(configurationOf("https://one-more.example"))
        assertThat(memory.configurationOf("https://issuer0.example")).isNotNull()
        assertThat(memory.configurationOf("https://issuer1.example")).isNull()
        assertThat(memory.configurationOf("https://issuer2.example")).isNotNull()
        // Base64 makes three quarters of the room more than all of it.
        memory.remember(configurationOf("https://large.example", LeafMemory.MAX_CHARACTERS / 2))
        memory.remember(configurationOf("https://large-too.example", LeafMemory.MAX_CHARACTERS / 2))
        assertThat(memory.configurationOf("https://large.example")).isNull()
        assertThat(memory.configurationOf("https://large-too.example")).isNotNull()
        memory.remember(configurationOf("https://too-large.example", LeafMemory.MAX_CHARACTERS))
        assertThat(memory.configurationOf("https://too-large.example")).isNull()
    }

    private class MovingClock(
        var now: java.time.Instant,
    ) : java.time.Clock() {
        override fun getZone(): java.time.ZoneId = java.time.ZoneOffset.UTC

        override fun withZone(zone: java.time.ZoneId) = this

        override fun instant() = now
    }

    private companion object {
        /** Seconds from the tests' now: when the configuration the issuer serves was issued. */
        const val NOW = -600L
        const val DAY = 86_400L
        const val YEAR = 365 * DAY
    }
}
