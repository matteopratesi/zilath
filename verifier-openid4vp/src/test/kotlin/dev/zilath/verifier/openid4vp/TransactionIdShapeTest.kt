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

import dev.zilath.verifier.core.SdJwtVcCredentialVerifier
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test

/** The id of a request comes from its URL, sent by nobody authenticated: what reaches the store. */
class TransactionIdShapeTest : FlowTestSupport() {
    private val asked = mutableListOf<TransactionId>()
    private val store =
        object : TransactionStore by RetainingTransactionStore() {
            override fun get(id: TransactionId): Transaction? = null.also { asked += id }

            override fun compareAndUpdate(
                id: TransactionId,
                update: (Transaction) -> Transaction,
            ): Transaction? = null.also { asked += id }
        }
    private val ageConfig = AgeVerificationConfiguration("https://rp.example/age", config.trustEvaluator)
    private val flows: List<VerificationFlow> =
        listOf(
            OpenId4VpVerificationFlow(config, SdJwtVcCredentialVerifier(), store, clock),
            AgeVerificationFlow(ageConfig, SdJwtVcCredentialVerifier(), store, clock),
        )

    @Test
    fun `an id no flow could have generated is unknown, and the store is never asked for it`() {
        val shapes =
            listOf(
                "",
                "tx-1",
                "A".repeat(21),
                "A".repeat(23),
                "A".repeat(29),
                "A".repeat(31),
                "A".repeat(100_000),
                "A".repeat(29) + "\n",
                "A".repeat(21) + "/",
                "'; drop table t;--" + "A".repeat(12),
            )
        for (flow in flows) {
            for (id in shapes.map(::TransactionId)) {
                assertThat(flow.requestJwtFor(id)).isNull()
                assertThat(flow.handleWalletResponse(id, DirectPostBody(mapOf("error" to "access_denied"))))
                    .isEqualTo(HandledResponse(FlowOutcome.Unknown))
                assertThat(flow.awaitOutcome(id, PollToken("any"))).isEqualTo(FlowOutcome.Unknown)
                assertThat(flow.consumeResponseCode(id, "any-code")).isNull()
            }
        }
        assertThat(asked).isEmpty()
    }

    @Test
    fun `every id either flow generates is looked up, and so is one without the flow digest`() {
        val generated =
            List(50) { flows[0].start(PresentationRequest.forTestPid("urn:zilath:test:entitlement")).id } +
                List(50) { flows[1].start(PresentationRequest.forAgeOver(18)).id }
        val older = TransactionId("abcXYZ0123456789-_abcd")
        for (id in generated + older) {
            flows[0].awaitOutcome(id, PollToken("any"))
        }
        assertThat(asked).containsExactlyElementsOf(generated + older)
    }
}
