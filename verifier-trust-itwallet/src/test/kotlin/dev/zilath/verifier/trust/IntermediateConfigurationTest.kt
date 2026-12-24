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
import dev.zilath.verifier.trust.FederationFixtures.anchorKey
import dev.zilath.verifier.trust.FederationFixtures.inputFor
import dev.zilath.verifier.trust.FederationFixtures.intermediateKey
import dev.zilath.verifier.trust.FederationFixtures.intermediatedChain
import dev.zilath.verifier.trust.FederationFixtures.jwksClaim
import dev.zilath.verifier.trust.FederationFixtures.leafFederationKey
import dev.zilath.verifier.trust.FederationFixtures.signedStatement
import dev.zilath.verifier.trust.FederationFixtures.trustedKeyIds
import dev.zilath.verifier.trust.FederationFixtures.untrustedReason
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test

/**
 * The configuration of an intermediate fetched while resolving a chain: held to its validity
 * window and to a signature of the key its `kid` names in its own `jwks`. The statements are
 * held to the attested keys.
 */
class IntermediateConfigurationTest {
    private val issuerKid = TestVectors.issuerEcKey.keyID

    /** The key the intermediate has besides [intermediateKey], before or after it. */
    private val otherKey = ECKeyGenerator(Curve.P_256).keyID("int-other").generate()

    private fun intermediateConfiguration(
        signer: ECKey = intermediateKey,
        issuedAt: Long = -600,
        expiresIn: Long = 3600,
        keys: List<ECKey> = listOf(signer),
        id: String = INTERMEDIATE_ID,
    ) = signedStatement(
        signer,
        id,
        id,
        issuedAtOffsetSeconds = issuedAt,
        expiresInSeconds = expiresIn,
    ) {
        claim("jwks", jwksClaim(*keys.toTypedArray()))
        claim("authority_hints", listOf(ANCHOR_ID))
        claim("metadata", mapOf("federation_entity" to mapOf("federation_fetch_endpoint" to "$id/fetch")))
    }

    private fun federation(configuration: String): ScriptedFederation {
        val (leaf, aboutLeaf, aboutIntermediate) = intermediatedChain()
        return ScriptedFederation()
            .publishes(LEAF_ID, leaf)
            .publishes(INTERMEDIATE_ID, configuration)
            .publishes(ANCHOR_ID, FederationFixtures.anchorConfiguration())
            .vouches(INTERMEDIATE_ID, LEAF_ID, aboutLeaf)
            .vouches(ANCHOR_ID, INTERMEDIATE_ID, aboutIntermediate)
    }

    private fun decide(configuration: String) = evaluatorOver(federation(configuration)).evaluate(inputFor())

    private fun assertRefused(
        configuration: String,
        why: String,
    ) = assertThat(untrustedReason(decide(configuration)))
        .startsWith("an intermediate's entity configuration is refused: ")
        .contains(why)

    @Test
    fun `during a key change a configuration signed with the key the superior does not attest is accepted`() {
        // The superior attests one key, which signs the statements, and the configuration is signed
        // with the other, listing both: the old one not yet replaced, or the new one not yet attested.
        for (keys in listOf(listOf(otherKey, intermediateKey), listOf(intermediateKey, otherKey))) {
            val configuration = intermediateConfiguration(signer = otherKey, keys = keys)
            assertThat(trustedKeyIds(decide(configuration))).containsExactly(issuerKid)
        }
    }

    @Test
    fun `a statement signed with a key only the configuration lists is still refused`() {
        val federation =
            federation(intermediateConfiguration(keys = listOf(intermediateKey, otherKey))).vouches(
                INTERMEDIATE_ID,
                LEAF_ID,
                signedStatement(otherKey, INTERMEDIATE_ID, LEAF_ID) { claim("jwks", jwksClaim(leafFederationKey)) },
            )
        assertThat(untrustedReason(evaluatorOver(federation).evaluate(inputFor()))).contains("kid")
    }

    @Test
    fun `a configuration its own jwks does not verify is refused`() {
        assertRefused(
            intermediateConfiguration(keys = listOf(otherKey)),
            "no trusted key matches an entity statement's kid",
        )
        val impostor = ECKeyGenerator(Curve.P_256).keyID(intermediateKey.keyID).generate()
        assertRefused(
            intermediateConfiguration(signer = impostor, keys = listOf(intermediateKey)),
            "signature does not verify",
        )
        val withoutKid = ECKeyGenerator(Curve.P_256).generate()
        assertRefused(intermediateConfiguration(signer = withoutKid, keys = listOf(intermediateKey)), "has no kid")
    }

    @Test
    fun `an anchor that signs with a key not configured is told apart from any other statement`() {
        val renewed =
            signedStatement(otherKey, ANCHOR_ID, ANCHOR_ID) {
                claim("jwks", jwksClaim(otherKey))
                claim(
                    "metadata",
                    mapOf("federation_entity" to mapOf("federation_fetch_endpoint" to "$ANCHOR_ID/fetch")),
                )
            }
        val federation = federation(intermediateConfiguration()).publishes(ANCHOR_ID, renewed)
        assertThat(untrustedReason(evaluatorOver(federation).evaluate(inputFor())))
            .isEqualTo("the trust anchor's entity configuration is signed with a key that is not configured")
    }

    @Test
    fun `an expired or not yet valid intermediate configuration is refused`() {
        assertRefused(intermediateConfiguration(expiresIn = -120), "expired")
        assertRefused(intermediateConfiguration(issuedAt = 120), "not yet valid")
        // Within the minute of tolerance every other statement is given.
        assertThat(trustedKeyIds(decide(intermediateConfiguration(expiresIn = -30)))).containsExactly(issuerKid)
    }

    @Test
    fun `the refusal is final, the carried statements do not make good for it`() {
        val federation = federation(intermediateConfiguration(keys = listOf(otherKey)))
        val evaluator = evaluatorOver(federation, offlineFallback = true)
        assertThat(untrustedReason(evaluator.evaluate(inputFor(trustChain = intermediatedChain()))))
            .contains("intermediate's entity configuration")
        // Also when the refresh along the provided path fetched it: the leaf's host is silent.
        federation.goesSilent(LEAF_ID)
        assertThat(untrustedReason(evaluator.evaluate(inputFor(trustChain = intermediatedChain()))))
            .contains("intermediate's entity configuration")
    }

    @Test
    fun `an intermediate with a bad configuration gives way to a second good superior`() {
        val second = "https://int2.example"
        val leaf =
            signedStatement(leafFederationKey, LEAF_ID, LEAF_ID) {
                claim("jwks", jwksClaim(leafFederationKey))
                claim("authority_hints", listOf(INTERMEDIATE_ID, second))
                claim("metadata", mapOf("openid_credential_issuer" to FederationFixtures.credentialIssuerSection()))
            }
        val federation =
            federation(intermediateConfiguration(expiresIn = -120))
                .publishes(LEAF_ID, leaf)
                .publishes(second, intermediateConfiguration(signer = otherKey, id = second))
                .vouches(
                    second,
                    LEAF_ID,
                    signedStatement(otherKey, second, LEAF_ID) { claim("jwks", jwksClaim(leafFederationKey)) },
                ).vouches(
                    ANCHOR_ID,
                    second,
                    signedStatement(anchorKey, ANCHOR_ID, second) { claim("jwks", jwksClaim(otherKey)) },
                )
        assertThat(trustedKeyIds(evaluatorOver(federation).evaluate(inputFor()))).containsExactly(issuerKid)
        assertThat(federation.fetched).contains(ScriptedFederation.statementUrl(second, LEAF_ID))
    }

    @Test
    fun `a genuine intermediate configuration is accepted without one more fetch`() {
        val federation = federation(intermediateConfiguration())
        assertThat(trustedKeyIds(evaluatorOver(federation).evaluate(inputFor()))).containsExactly(issuerKid)
        assertThat(federation.fetched).hasSize(5)
    }
}
