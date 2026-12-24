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
package dev.zilath.demo

import com.nimbusds.jose.jwk.Curve
import com.nimbusds.jose.jwk.gen.ECKeyGenerator
import com.nimbusds.jwt.SignedJWT
import dev.zilath.verifier.core.CredentialStatus
import dev.zilath.verifier.core.IpzsFederationSnapshot
import dev.zilath.verifier.core.StatusChecker
import dev.zilath.verifier.core.TrustDecision
import dev.zilath.verifier.core.TrustEvaluator
import dev.zilath.verifier.openid4vp.RelyingPartyConfiguration
import dev.zilath.verifier.openid4vp.RpEndpoints
import dev.zilath.verifier.openid4vp.RpEntityConfiguration
import dev.zilath.verifier.openid4vp.RpFederationConfig
import dev.zilath.verifier.openid4vp.RpKeys
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test
import java.time.Clock
import java.time.Instant
import java.time.ZoneOffset

/**
 * What `verifier-openid4vp` publishes about a relying party, run through the policy engine of
 * `verifier-trust-itwallet` against the policy of the production IT-Wallet trust anchor. It is
 * here because this module has both on its test classpath and neither published one does.
 */
class RpMetadataPolicyTest {
    private val clock = Clock.fixed(Instant.parse("2026-09-24T12:00:00Z"), ZoneOffset.UTC)

    @Test
    fun `a relying party's metadata satisfies the production anchor's policy, with a redirect or without`() {
        for (callback in listOf("https://rp.example/cb", null)) {
            val published = metadataOf(callback)

            val resolved = resolve(published)

            assertThat(resolved.keys).containsAll(published.keys.map { it.toString() })
        }
    }

    @Test
    fun `the policy engine refuses metadata that leaves an essential parameter out`() {
        val published = metadataOf(callback = null)
        val verifier = published["openid_credential_verifier"] as Map<*, *>
        for (parameter in listOf("authorization_signed_response_alg", "redirect_uris")) {
            val without = published + ("openid_credential_verifier" to verifier - parameter)
            assertThat(runCatching { resolve(without) }.isFailure).`as`(parameter).isTrue()
        }
    }

    private fun metadataOf(callback: String?): Map<Any?, Any?> {
        val federation =
            RpFederationConfig(
                entityId = "https://rp.example",
                federationKey = ECKeyGenerator(Curve.P_256).keyID("rp-fed").generate(),
                authorityHints = listOf("https://trust-anchor.example"),
                organizationName = "Teatro di Prova",
                contacts = listOf("biglietteria@teatro.example"),
            )
        val config =
            RelyingPartyConfiguration(
                clientId = "openid_federation:https://rp.example",
                endpoints =
                    RpEndpoints(
                        "https://rp.example/openid4vp/request",
                        "https://rp.example/openid4vp/response",
                        sameDeviceCallbackBase = callback,
                    ),
                keys = RpKeys(requestSigningKey = ECKeyGenerator(Curve.P_256).keyID("rp-sign").generate()),
                trustEvaluator = TrustEvaluator { _ -> TrustDecision.Untrusted("policy test") },
                statusChecker = StatusChecker { _, _ -> CredentialStatus.VALID },
                federation = federation,
            )
        val statement = SignedJWT.parse(RpEntityConfiguration.build(config, federation, clock))
        return statement.jwtClaimsSet
            .getJSONObjectClaim("metadata")
            .entries
            .associate { it.key to it.value }
    }

    /**
     * `MetadataPolicy.resolve`, the engine trust evaluation runs. It is internal to its module,
     * so it is reached by reflection; it throws when the metadata does not satisfy the policy.
     */
    private fun resolve(metadata: Map<Any?, Any?>): Map<*, *> {
        val engine = Class.forName("dev.zilath.verifier.trust.MetadataPolicy")
        val resolve = engine.declaredMethods.single { it.name == "resolve" && it.parameterCount == 3 }
        resolve.isAccessible = true
        val instance = engine.getDeclaredField("INSTANCE").apply { isAccessible = true }.get(null)
        val policy =
            SignedJWT
                .parse(IpzsFederationSnapshot.statementAboutCedIssuer)
                .jwtClaimsSet
                .getJSONObjectClaim("metadata_policy")
        return resolve.invoke(instance, metadata, listOf(policy), emptySet<String>()) as Map<*, *>
    }
}
