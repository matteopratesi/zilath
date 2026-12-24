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

import com.nimbusds.jose.util.JSONObjectUtils
import dev.zilath.verifier.core.TestVectors
import dev.zilath.verifier.trust.FederationFixtures.ANCHOR_ID
import dev.zilath.verifier.trust.FederationFixtures.LEAF_ID
import dev.zilath.verifier.trust.FederationFixtures.anchorKey
import dev.zilath.verifier.trust.FederationFixtures.chainEvaluator
import dev.zilath.verifier.trust.FederationFixtures.inputFor
import dev.zilath.verifier.trust.FederationFixtures.jwksClaim
import dev.zilath.verifier.trust.FederationFixtures.leafConfiguration
import dev.zilath.verifier.trust.FederationFixtures.leafFederationKey
import dev.zilath.verifier.trust.FederationFixtures.trustedKeyIds
import dev.zilath.verifier.trust.FederationFixtures.untrustedReason
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test

/**
 * A member name written twice in one object of a superior's directives: a parser keeps the last
 * one, and what the first restricted is gone (OID-FED 1.0 §6.1.2 for metadata_policy).
 */
class RepeatedMemberTest {
    private val issuerKid = TestVectors.issuerEcKey.keyID

    /** The anchor's statement about the leaf, its payload ending with [members] as written. */
    private fun decide(members: String): dev.zilath.verifier.core.TrustDecision {
        val keys = JSONObjectUtils.toJSONString(jwksClaim(leafFederationKey))
        val payload =
            """{"iss":"$ANCHOR_ID","sub":"$LEAF_ID",""" + FederationFixtures.rawValidityWindow() +
                ""","jwks":$keys,$members}"""
        val statement = FederationFixtures.signedRawStatement(anchorKey, payload)
        return chainEvaluator().evaluate(inputFor(trustChain = listOf(leafConfiguration(), statement)))
    }

    @Test
    fun `a repeated name in metadata_policy, constraints or metadata fails the chain`() {
        val issuer = "openid_credential_issuer"
        val repeated =
            mapOf(
                "entity type" to """"metadata_policy":{"$issuer":{"x":{"essential":true}},"$issuer":{}}""",
                "parameter" to """"metadata_policy":{"$issuer":{"x":{"essential":true},"x":{}}}""",
                "operator" to """"metadata_policy":{"$issuer":{"x":{"essential":true,"essential":false}}}""",
                "constraint" to """"constraints":{"max_path_length":0,"max_path_length":5}""",
                "nested constraint" to
                    """"constraints":{"naming_constraints":{"excluded":[".example"],"excluded":[]}}""",
                "metadata" to """"metadata":{"$issuer":{"a":1,"a":2}}""",
                "inside an array" to """"metadata":{"$issuer":{"a":[{"b":1,"b":2}]}}""",
                "escaped name" to """"metadata_policy":{"$issuer":{"x":{"essential":true},"\u0078":{}}}""",
            )
        repeated.forEach { (what, members) ->
            assertThat(untrustedReason(decide(members))).describedAs(what).contains("repeats a member name")
        }
    }

    @Test
    fun `the same name in different objects, or repeated elsewhere, is not refused`() {
        val harmless =
            listOf(
                """"metadata_policy":{"a_type":{"x":{"essential":true}},"b_type":{"x":{"essential":true}}}""",
                """"metadata":{"openid_credential_issuer":{"a":[{"b":1},{"b":1}]}}""",
                """"something_else":{"a":1,"a":2}""",
            )
        harmless.forEach { members ->
            assertThat(trustedKeyIds(decide(members))).describedAs(members).containsExactly(issuerKid)
        }
    }
}
