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
import dev.zilath.verifier.core.RawPresentation
import dev.zilath.verifier.core.RejectionReason
import dev.zilath.verifier.core.SdJwtVcCredentialVerifier
import dev.zilath.verifier.core.VerificationContext
import dev.zilath.verifier.core.VerificationResult
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test
import java.time.Duration

/** What holds of a transaction whatever arrives, and whenever: found unguarded by breaking each rule on purpose. */
class TransactionInvariantsTest : FlowTestSupport() {
    private val accessDenied = DirectPostBody(mapOf("error" to "access_denied"))
    private val pid = PresentationRequest.forTestPid("urn:zilath:test:entitlement")
    private val store = RetainingTransactionStore()

    private fun verifierOf(verify: (RawPresentation, VerificationContext) -> VerificationResult) =
        object : CredentialVerifier {
            override fun verify(
                presentation: RawPresentation,
                ctx: VerificationContext,
            ): VerificationResult = verify(presentation, ctx)
        }

    @Test
    fun `an error posted while the first response is being verified does not take its place`() {
        // Between the nonce being consumed and the outcome being recorded there is none yet:
        // whoever knows the public id could end somebody's verification as a wallet error.
        lateinit var flow: OpenId4VpVerificationFlow
        lateinit var started: StartedTransaction
        lateinit var meanwhile: HandledResponse
        val interrupted =
            verifierOf { presentation, ctx ->
                meanwhile = flow.handleWalletResponse(started.id, accessDenied)
                SdJwtVcCredentialVerifier().verify(presentation, ctx)
            }
        flow = OpenId4VpVerificationFlow(config, interrupted, store, clock)
        started = flow.start(pid, FlowMode.SAME_DEVICE)

        val first = flow.handleWalletResponse(started.id, walletBody(started, source = flow))

        assertThat(meanwhile).isEqualTo(HandledResponse(FlowOutcome.WalletErrorAcknowledged("access_denied")))
        assertThat(first.outcome).isInstanceOf(FlowOutcome.Verified::class.java)
        val code = checkNotNull(first.redirectUri).substringAfter("response_code=")
        val reader = checkNotNull(flow.consumeResponseCode(started.id, code))
        assertThat(flow.awaitOutcome(started.id, reader)).isEqualTo(first.outcome)
    }

    @Test
    fun `a cross-device response earns no return ticket, though the relying party has a callback`() {
        // Its code would move the right to read the outcome from the checkout to the wallet.
        val flow = OpenId4VpVerificationFlow(config, SdJwtVcCredentialVerifier(), store, clock)
        assertThat(config.endpoints.sameDeviceCallbackBase).isNotNull()
        val verified = flow.start(pid)
        val cancelled = flow.start(pid)

        val answers =
            listOf(
                flow.handleWalletResponse(verified.id, walletBody(verified, source = flow)),
                flow.handleWalletResponse(cancelled.id, accessDenied),
            )

        assertThat(answers.map { it.redirectUri }).containsOnlyNulls()
        assertThat(answers.first().outcome).isInstanceOf(FlowOutcome.Verified::class.java)
        for (started in listOf(verified, cancelled)) assertThat(store.get(started.id)?.responseCodeHash).isNull()
    }

    @Test
    fun `an Error during the verification ends the transaction too`() {
        // Not only an Exception: a class missing at runtime is a NoClassDefFoundError, and the
        // nonce is already spent when it is thrown.
        val broken = verifierOf { _, _ -> throw NoClassDefFoundError("com/example/Missing") }
        val flow = OpenId4VpVerificationFlow(config, broken, store, clock)
        val started = flow.start(pid)

        val handled = flow.handleWalletResponse(started.id, walletBody(started, source = flow))

        val rejected = FlowOutcome.Rejected(RejectionReason.INTERNAL_ERROR, "verification pipeline failure")
        assertThat(handled.outcome).isEqualTo(rejected)
        assertThat(flow.awaitOutcome(started.id, started.pollToken)).isEqualTo(rejected)
    }

    @Test
    fun `a wallet response that finds the transaction expired redacts what it holds`() {
        val flow = OpenId4VpVerificationFlow(config, SdJwtVcCredentialVerifier(), store, clock)
        val late = listOf(accessDenied, DirectPostBody(emptyMap())).map { flow.start(pid) to it }
        for ((started, _) in late) {
            flow.handleWalletResponse(started.id, walletBody(started, source = flow))
            assertThat(store.get(started.id)?.outcome).isInstanceOf(FlowOutcome.Verified::class.java)
        }
        clock.advance(config.transactionTimeToLive + Duration.ofSeconds(1))

        for ((started, body) in late) {
            flow.handleWalletResponse(started.id, body)
            assertThat(store.get(started.id)?.outcome).isEqualTo(FlowOutcome.Expired)
        }
    }
}
