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
import dev.zilath.verifier.core.TrustDecision
import dev.zilath.verifier.core.TrustEvaluator
import dev.zilath.verifier.openid4vp.AgeVerificationConfiguration
import dev.zilath.verifier.openid4vp.AgeVerificationFlow
import dev.zilath.verifier.openid4vp.OpenId4VpVerificationFlow
import dev.zilath.verifier.openid4vp.PresentationRequest
import dev.zilath.verifier.openid4vp.VerificationFlow
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test
import org.springframework.beans.factory.annotation.Qualifier
import org.springframework.context.annotation.Bean
import org.springframework.context.annotation.Configuration
import org.springframework.context.annotation.Import
import java.time.Clock

/**
 * An application that asks for a Proof of Age beside what the starter does. The flow is a
 * [VerificationFlow] like the starter's, which steps back for a bean of that type: declared with
 * `defaultCandidate = false` it is not one the starter, or an injection point without its
 * name, takes for its own.
 */
class AgeVerificationBesideTest {
    private val signingKey = ECKeyGenerator(Curve.P_256).keyID("rp-sign").generate()

    @Configuration(proxyBeanMethods = false)
    @Import(ApplicationBeans::class)
    class WithAgeVerification {
        @Bean(defaultCandidate = false)
        fun ageVerificationFlow(clock: Clock): AgeVerificationFlow =
            AgeVerificationFlow.withInMemoryStore(
                AgeVerificationConfiguration(
                    responseUriBase = "https://rp.example/age/response",
                    trustEvaluator = TrustEvaluator { TrustDecision.Untrusted("not reached") },
                ),
                ScriptedVerifier(),
                clock,
            )

        @Bean
        fun checkout(
            starters: VerificationFlow,
            @Qualifier("ageVerificationFlow") age: AgeVerificationFlow,
        ): Checkout = Checkout(starters, age)
    }

    class Checkout(
        val starters: VerificationFlow,
        val age: AgeVerificationFlow,
    )

    @Test
    fun `the starter's flow and endpoints stay its own beside an age verification flow`() {
        starterRunnerWith(signingKey, WithAgeVerification::class.java).run { context ->
            assertThat(context).hasNotFailed().hasSingleBean(OpenId4VpController::class.java)
            val checkout = context.getBean(Checkout::class.java)
            assertThat(checkout.starters).isInstanceOf(OpenId4VpVerificationFlow::class.java)

            val byAge = checkout.age.start(PresentationRequest.forAgeOver(18))
            val controller = context.getBean(OpenId4VpController::class.java)
            assertThat(byAge.qrPayload).startsWith("av://?")
            assertThat(controller.requestObject(byAge.id.value)).isEqualTo(controller.requestObject("no-such-id"))
            val byPid = checkout.starters.start(PresentationRequest.forTestPid("urn:zilath:test:entitlement"))
            assertThat(controller.requestObject(byPid.id.value).statusCode.value()).isEqualTo(200)
        }
    }
}
