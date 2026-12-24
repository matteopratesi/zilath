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
import dev.zilath.verifier.trust.FederationFixtures.INTERMEDIATE_ID
import dev.zilath.verifier.trust.FederationFixtures.LEAF_ID
import dev.zilath.verifier.trust.FederationFixtures.inputFor
import dev.zilath.verifier.trust.FederationFixtures.intermediateKey
import dev.zilath.verifier.trust.FederationFixtures.intermediatedChain
import dev.zilath.verifier.trust.FederationFixtures.jwksClaim
import dev.zilath.verifier.trust.FederationFixtures.signedStatement
import dev.zilath.verifier.trust.FederationFixtures.trustedKeyIds
import dev.zilath.verifier.trust.FederationFixtures.untrustedReason
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test

/**
 * The configuration of an intermediate fetched while resolving a chain: held to its validity
 * window and to the keys the superior's statement about that intermediate attests.
 */
class IntermediateConfigurationTest {
    private val issuerKid = TestVectors.issuerEcKey.keyID

    private fun intermediateConfiguration(
        signer: ECKey = intermediateKey,
        issuedAt: Long = -600,
        expiresIn: Long = 3600,
    ) = signedStatement(
        signer,
        INTERMEDIATE_ID,
        INTERMEDIATE_ID,
        issuedAtOffsetSeconds = issuedAt,
        expiresInSeconds = expiresIn,
    ) {
        claim("jwks", jwksClaim(signer))
        claim("authority_hints", listOf(FederationFixtures.ANCHOR_ID))
        claim(
            "metadata",
            mapOf("federation_entity" to mapOf("federation_fetch_endpoint" to "$INTERMEDIATE_ID/fetch")),
        )
    }

    private fun federation(configuration: String): ScriptedFederation {
        val (leaf, aboutLeaf, aboutIntermediate) = intermediatedChain()
        return ScriptedFederation()
            .publishes(LEAF_ID, leaf)
            .publishes(INTERMEDIATE_ID, configuration)
            .publishes(FederationFixtures.ANCHOR_ID, FederationFixtures.anchorConfiguration())
            .vouches(INTERMEDIATE_ID, LEAF_ID, aboutLeaf)
            .vouches(FederationFixtures.ANCHOR_ID, INTERMEDIATE_ID, aboutIntermediate)
    }

    private fun decide(configuration: String) = evaluatorOver(federation(configuration)).evaluate(inputFor())

    @Test
    fun `an intermediate configuration signed with a key its superior does not attest is refused`() {
        val impostor = ECKeyGenerator(Curve.P_256).keyID(intermediateKey.keyID).generate()
        assertThat(untrustedReason(decide(intermediateConfiguration(signer = impostor))))
            .contains("intermediate's entity configuration")
        val unknownKid = ECKeyGenerator(Curve.P_256).keyID("someone-else").generate()
        assertThat(untrustedReason(decide(intermediateConfiguration(signer = unknownKid)))).contains("kid")
    }

    @Test
    fun `an expired or not yet valid intermediate configuration is refused`() {
        assertThat(untrustedReason(decide(intermediateConfiguration(expiresIn = -120)))).contains("expired")
        assertThat(untrustedReason(decide(intermediateConfiguration(issuedAt = 120)))).contains("not yet valid")
        // Within the minute of tolerance every other statement is given.
        assertThat(trustedKeyIds(decide(intermediateConfiguration(expiresIn = -30)))).containsExactly(issuerKid)
    }

    @Test
    fun `the refusal is final, the carried statements do not make good for it`() {
        val impostor = ECKeyGenerator(Curve.P_256).keyID(intermediateKey.keyID).generate()
        val federation = federation(intermediateConfiguration(signer = impostor))
        val evaluator = evaluatorOver(federation, offlineFallback = true)
        assertThat(untrustedReason(evaluator.evaluate(inputFor(trustChain = intermediatedChain()))))
            .contains("intermediate's entity configuration")
        // Also when the refresh along the provided path fetched it: the leaf's host is silent.
        federation.goesSilent(LEAF_ID)
        assertThat(untrustedReason(evaluator.evaluate(inputFor(trustChain = intermediatedChain()))))
            .contains("intermediate's entity configuration")
    }

    @Test
    fun `a genuine intermediate configuration is accepted without one more fetch`() {
        val federation = federation(intermediateConfiguration())
        assertThat(trustedKeyIds(evaluatorOver(federation).evaluate(inputFor()))).containsExactly(issuerKid)
        assertThat(federation.fetched).hasSize(5)
    }
}
