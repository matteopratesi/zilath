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

import com.nimbusds.jose.jwk.ECKey
import com.nimbusds.jose.util.JSONObjectUtils
import dev.zilath.verifier.core.TestVectors
import dev.zilath.verifier.trust.FederationFixtures.ANCHOR_ID
import dev.zilath.verifier.trust.FederationFixtures.INTERMEDIATE_ID
import dev.zilath.verifier.trust.FederationFixtures.LEAF_ID
import dev.zilath.verifier.trust.FederationFixtures.anchorKey
import dev.zilath.verifier.trust.FederationFixtures.chainEvaluator
import dev.zilath.verifier.trust.FederationFixtures.inputFor
import dev.zilath.verifier.trust.FederationFixtures.intermediateKey
import dev.zilath.verifier.trust.FederationFixtures.jwksClaim
import dev.zilath.verifier.trust.FederationFixtures.leafConfiguration
import dev.zilath.verifier.trust.FederationFixtures.leafFederationKey
import dev.zilath.verifier.trust.FederationFixtures.trustedKeyIds
import dev.zilath.verifier.trust.FederationFixtures.untrustedReason
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test

/** JSON has one number type: 1, 1.0 and 1e0 are the same number to a policy and a constraint. */
class WholeNumberTest {
    private val issuerKid = TestVectors.issuerEcKey.keyID

    private fun statement(
        signer: ECKey,
        issuer: String,
        subject: String,
        subjectKey: ECKey,
        members: String,
    ): String {
        val keys = JSONObjectUtils.toJSONString(jwksClaim(subjectKey))
        val payload =
            """{"iss":"$issuer","sub":"$subject",""" + FederationFixtures.rawValidityWindow() +
                ""","jwks":$keys,$members}"""
        return FederationFixtures.signedRawStatement(signer, payload)
    }

    private fun direct(members: String) =
        chainEvaluator().evaluate(
            inputFor(
                trustChain =
                    listOf(
                        leafConfiguration(),
                        statement(anchorKey, ANCHOR_ID, LEAF_ID, leafFederationKey, members),
                    ),
            ),
        )

    private fun intermediated(
        fromIntermediate: String,
        fromAnchor: String,
    ) = chainEvaluator().evaluate(
        inputFor(
            trustChain =
                listOf(
                    leafConfiguration(authorityHint = INTERMEDIATE_ID),
                    statement(intermediateKey, INTERMEDIATE_ID, LEAF_ID, leafFederationKey, fromIntermediate),
                    statement(anchorKey, ANCHOR_ID, INTERMEDIATE_ID, intermediateKey, fromAnchor),
                ),
        ),
    )

    private fun policy(operators: String) = """"metadata_policy":{"openid_credential_issuer":{"n":$operators}}"""

    private fun published(number: String) = """"metadata":{"openid_credential_issuer":{"n":$number}}"""

    @Test
    fun `max_path_length written with a decimal part or an exponent is the integer it is`() {
        for (zero in listOf("0.0", "0e0")) {
            assertThat(trustedKeyIds(direct(""""constraints":{"max_path_length":$zero}""")))
                .describedAs(zero)
                .containsExactly(issuerKid)
        }
        val one = """"constraints":{"max_path_length":1e0}"""
        assertThat(trustedKeyIds(intermediated(""""x":1""", one))).containsExactly(issuerKid)
        for (wrong in listOf("1.5", "-1.0", "1e300")) {
            assertThat(untrustedReason(direct(""""constraints":{"max_path_length":$wrong}""")))
                .describedAs(wrong)
                .contains("malformed constraints")
        }
    }

    @Test
    fun `a policy compares 1 with 1 point 0 as equal`() {
        val oneOf = policy("""{"one_of":[1.0,2]}""")
        assertThat(trustedKeyIds(direct(published("1") + "," + oneOf))).containsExactly(issuerKid)
        assertThat(untrustedReason(direct(published("1.5") + "," + oneOf))).contains("one_of")
        assertThat(
            trustedKeyIds(intermediated(policy("""{"value":1}"""), policy("""{"value":1.0}"""))),
        ).containsExactly(issuerKid)
    }
}
