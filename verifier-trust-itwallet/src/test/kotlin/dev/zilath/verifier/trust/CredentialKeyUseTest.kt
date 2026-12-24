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

import dev.zilath.verifier.core.TestVectors
import dev.zilath.verifier.trust.FederationFixtures.anchorStatementAboutLeaf
import dev.zilath.verifier.trust.FederationFixtures.chainEvaluator
import dev.zilath.verifier.trust.FederationFixtures.credentialIssuerSection
import dev.zilath.verifier.trust.FederationFixtures.inputFor
import dev.zilath.verifier.trust.FederationFixtures.leafConfiguration
import dev.zilath.verifier.trust.FederationFixtures.trustedKeyIds
import dev.zilath.verifier.trust.FederationFixtures.untrustedReason
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test

/** Which of the keys an issuer publishes may verify a credential, by what it says of each. */
class CredentialKeyUseTest {
    private val issuerKid = TestVectors.issuerEcKey.keyID

    private fun key(
        kid: String,
        vararg members: Pair<String, Any>,
    ): Map<String, Any?> =
        TestVectors.issuerEcKey.toPublicJWK().toJSONObject() - setOf("use", "key_ops") + ("kid" to kid) + members

    private fun decide(vararg keys: Map<String, Any?>) =
        chainEvaluator().evaluate(
            inputFor(
                trustChain =
                    listOf(
                        leafConfiguration(
                            metadata =
                                mapOf(
                                    "openid_credential_issuer" to
                                        credentialIssuerSection("jwks" to mapOf("keys" to keys.toList())),
                                ),
                        ),
                        anchorStatementAboutLeaf(),
                    ),
            ),
        )

    @Test
    fun `a key for encryption, without verify or revoked as compromised verifies no credential`() {
        val decision =
            decide(
                key("signing", "use" to "sig"),
                key("encryption", "use" to "enc"),
                key("no-verify", "key_ops" to listOf("encrypt")),
                key("compromised", "revoked" to mapOf("revoked_at" to 1, "reason" to "compromised")),
            )
        assertThat(trustedKeyIds(decision)).containsExactly("signing")

        assertThat(untrustedReason(decide(key("encryption", "use" to "enc"))))
            .contains("no credential signing keys")
    }

    @Test
    fun `a key that may sign keeps verifying credentials, past its exp or superseded too`() {
        val past = TestVectors.NOW.epochSecond - 86_400
        val decision =
            decide(
                key(issuerKid),
                key("verify", "key_ops" to listOf("verify")),
                key("expired", "use" to "sig", "exp" to past),
                key("superseded", "revoked" to mapOf("revoked_at" to past, "reason" to "superseded")),
                key("unexplained", "revoked" to mapOf("revoked_at" to past)),
            )
        assertThat(trustedKeyIds(decision))
            .containsExactly(issuerKid, "verify", "expired", "superseded", "unexplained")
    }

    @Test
    fun `a public key listed for sign, or for nothing, still verifies credentials`() {
        // What an export of the public half of a signing key can carry.
        val decision =
            decide(
                key("sign", "key_ops" to listOf("sign")),
                key("sign-sig", "use" to "sig", "key_ops" to listOf("sign")),
                key("empty", "key_ops" to emptyList<String>()),
            )
        assertThat(trustedKeyIds(decision)).containsExactly("sign", "sign-sig", "empty")
    }

    @Test
    fun `an operation nobody registered beside verify does not drop the key`() {
        // RFC 7517 §4.3: "Other values MAY be used." The parser of the JWK refuses them.
        val decision = decide(key("private-use", "use" to "sig", "key_ops" to listOf("verify", "attest")))
        assertThat(trustedKeyIds(decision)).containsExactly("private-use")
    }

    @Test
    fun `a key whose key_ops is not a list verifies no credential`() {
        assertThat(untrustedReason(decide(key("text", "key_ops" to "verify"))))
            .contains("no credential signing keys")
    }
}
