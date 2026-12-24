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
package dev.zilath.verifier.spring

import com.nimbusds.jose.jwk.Curve
import com.nimbusds.jose.jwk.gen.ECKeyGenerator
import com.nimbusds.jwt.SignedJWT
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test
import org.springframework.boot.test.context.assertj.AssertableApplicationContext

/** What the starter refuses to start with, naming the property, and what it publishes for a federation. */
class StarterRefusalsTest {
    private val signingKey = ECKeyGenerator(Curve.P_256).keyID("rp-sign").generate()

    private val federation =
        arrayOf(
            "zilath.openid4vp.federation.entity-id=https://rp.example",
            "zilath.openid4vp.federation.federation-key-jwk=" +
                ECKeyGenerator(Curve.P_256).keyID("rp-fed").generate().toJSONString(),
            "zilath.openid4vp.federation.authority-hints[0]=https://trust-anchor.example",
            "zilath.openid4vp.federation.organization-name=Teatro di Prova",
            "zilath.openid4vp.federation.contacts[0]=biglietteria@teatro.example",
        )

    @Test
    fun `a blank client id or a missing base fails at startup, naming the property`() {
        for (property in listOf("client-id", "request-uri-base", "response-uri-base")) {
            starterRunner(signingKey)
                .withPropertyValues("zilath.openid4vp.$property=")
                .run { context ->
                    assertThat(startupFailureOf(context)).contains("zilath.openid4vp.$property is required")
                }
        }
    }

    @Test
    fun `a plain http endpoint fails at startup, naming the properties`() {
        starterRunner(signingKey)
            .withPropertyValues("zilath.openid4vp.response-uri-base=http://rp.example/openid4vp/response")
            .run { context ->
                assertThat(startupFailureOf(context)).contains("zilath.openid4vp", "responseUriBase", "https")
            }
    }

    private fun startupFailureOf(context: AssertableApplicationContext): String {
        assertThat(context).hasFailed()
        return generateSequence(context.startupFailure) { it.cause }.mapNotNull { it.message }.joinToString(" | ")
    }

    private fun federationEntity(vararg properties: String): Map<*, *> {
        lateinit var entity: Map<*, *>
        starterRunner(signingKey)
            .withPropertyValues(*federation, *properties)
            .run { context ->
                val served = context.getBean(OpenId4VpFederationController::class.java).entityConfiguration().body
                val metadata = SignedJWT.parse(served).jwtClaimsSet.getJSONObjectClaim("metadata")
                entity = metadata["federation_entity"] as Map<*, *>
            }
        return entity
    }

    @Test
    fun `the policy, logo and terms of service addresses are published when set`() {
        val entity =
            federationEntity(
                "zilath.openid4vp.federation.policy-uri=https://rp.example/privacy?lang=it",
                "zilath.openid4vp.federation.logo-uri=https://rp.example/logo.svg",
                "zilath.openid4vp.federation.tos-uri=https://rp.example/terms",
            )
        assertThat(entity["policy_uri"]).isEqualTo("https://rp.example/privacy?lang=it")
        assertThat(entity["logo_uri"]).isEqualTo("https://rp.example/logo.svg")
        assertThat(entity["tos_uri"]).isEqualTo("https://rp.example/terms")
        assertThat(federationEntity().keys).doesNotContain("policy_uri", "logo_uri", "tos_uri")
    }

    @Test
    fun `an address that is not https fails at startup`() {
        for (property in listOf("policy-uri", "logo-uri", "tos-uri")) {
            starterRunner(signingKey)
                .withPropertyValues(*federation, "zilath.openid4vp.federation.$property=http://rp.example/x")
                .run { context ->
                    assertThat(startupFailureOf(context)).contains("zilath.openid4vp.federation", "https URL")
                }
        }
    }
}
