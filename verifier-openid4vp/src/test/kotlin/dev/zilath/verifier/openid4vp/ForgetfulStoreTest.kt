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
package dev.zilath.verifier.openid4vp

import dev.zilath.verifier.core.CredentialVerifier
import dev.zilath.verifier.core.DisclosedClaims
import dev.zilath.verifier.core.RawPresentation
import dev.zilath.verifier.core.RejectionReason
import dev.zilath.verifier.core.VerificationContext
import dev.zilath.verifier.core.VerificationResult
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import org.assertj.core.api.Assertions.assertThat
import org.assertj.core.api.Assertions.assertThatThrownBy
import org.junit.jupiter.api.Test

/** A store that loses the final states: what the kit says of it, and what a flow does on it. */
class ForgetfulStoreTest : FlowTestSupport() {
    private val ofAge = DisclosedClaims(buildJsonObject { put("age_over_18", JsonPrimitive(true)) })
    private val verifier =
        object : CredentialVerifier {
            override fun verify(
                presentation: RawPresentation,
                ctx: VerificationContext,
            ) = VerificationResult.Verified(ofAge)
        }

    @Test
    fun `the conformance kit fails a store that reads a final state back as open`() {
        val kit =
            object : TransactionStoreContractTest() {
                override fun newStore(): TransactionStore = ForgetfulStateTransactionStore()
            }
        kit.openStore()

        assertThatThrownBy { kit.`a transaction reads back in the state it was written in`() }
            .isInstanceOf(AssertionError::class.java)
    }

    @Test
    fun `a transaction that already has an outcome is not answered again, whatever its state reads`() {
        val ageConfig = AgeVerificationConfiguration("https://rp.example/age", config.trustEvaluator)
        val ageFlow = AgeVerificationFlow(ageConfig, verifier, ForgetfulStateTransactionStore(), clock)
        val started = ageFlow.start(PresentationRequest.forAgeOver(18))
        val body = DirectPostBody(mapOf("vp_token" to """{"proof_of_age": ["x"]}""", "state" to started.id.value))
        assertThat(ageFlow.handleWalletResponse(started.id, body).outcome).isEqualTo(FlowOutcome.Verified(ofAge))

        val second = ageFlow.handleWalletResponse(started.id, body).outcome

        assertThat((second as FlowOutcome.Rejected).reason).isEqualTo(RejectionReason.REPLAY)
        assertThat(ageFlow.awaitOutcome(started.id, started.pollToken)).isEqualTo(FlowOutcome.Verified(ofAge))
    }

    @Test
    fun `nor is one of a flow whose transactions hold a response key`() {
        val keyed = OpenId4VpVerificationFlow(config, verifier, ForgetfulStateTransactionStore(), clock)
        val started = keyed.start(PresentationRequest.forTestPid("urn:zilath:test:entitlement"))
        val body = walletBody(started, source = keyed)
        assertThat(keyed.handleWalletResponse(started.id, body).outcome).isEqualTo(FlowOutcome.Verified(ofAge))

        val second = keyed.handleWalletResponse(started.id, body).outcome

        assertThat((second as FlowOutcome.Rejected).reason).isEqualTo(RejectionReason.REPLAY)
        assertThat(keyed.awaitOutcome(started.id, started.pollToken)).isEqualTo(FlowOutcome.Verified(ofAge))
        assertThat(keyed.requestJwtFor(started.id)).isNull()
    }
}
