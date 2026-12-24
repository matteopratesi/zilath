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
import org.assertj.core.api.Assertions.assertThatThrownBy
import org.junit.jupiter.api.Test
import java.time.Duration

/** A store call that fails while an outcome is being recorded: the nonce is already spent. */
class RecordingFailureTest : FlowTestSupport() {
    private val store = FailingRecordStore(RetainingTransactionStore())
    private val storeFlow = OpenId4VpVerificationFlow(config, SdJwtVcCredentialVerifier(), store, clock)
    private val pid = PresentationRequest.forTestPid("urn:zilath:test:entitlement")

    @Test
    fun `a store that fails twice while recording still ends with the outcome and the redirect`() {
        store.failures = 2

        assertReturnsAndReads(FlowMode.SAME_DEVICE)
    }

    @Test
    fun `an update that was committed before the store threw still answers with its redirect`() {
        store.failures = 1
        store.commitBeforeFailing = true

        assertReturnsAndReads(FlowMode.SAME_DEVICE)
    }

    @Test
    fun `a cross-device outcome survives a store that fails once`() {
        store.failures = 1
        val started = storeFlow.start(pid)

        val handled = storeFlow.handleWalletResponse(started.id, walletBody(started, source = storeFlow))

        assertThat(handled.outcome).isInstanceOf(FlowOutcome.Verified::class.java)
        assertThat(storeFlow.awaitOutcome(started.id, started.pollToken)).isEqualTo(handled.outcome)
    }

    @Test
    fun `a store that keeps failing is tried three times and its failure is passed on`() {
        store.failures = Int.MAX_VALUE
        val started = storeFlow.start(pid)
        val declined = DirectPostBody(mapOf("error" to "access_denied"))

        assertThatThrownBy { storeFlow.handleWalletResponse(started.id, declined) }
            .isInstanceOf(IllegalStateException::class.java)
            .hasMessage(FailingRecordStore.FAILURE)
        assertThat(store.recordingAttempts).isEqualTo(3)
    }

    @Test
    fun `an outcome is not recorded by an attempt made after the transaction expired`() {
        val entries = RetainingTransactionStore()
        var attempts = 0
        val expiring =
            object : TransactionStore by entries {
                override fun compareAndUpdate(
                    id: TransactionId,
                    update: (Transaction) -> Transaction,
                ): Transaction? {
                    if (entries.get(id)?.state == TransactionState.CREATED) return entries.compareAndUpdate(id, update)
                    // The first attempt fails and the transaction expires; the others write, then fail.
                    if (attempts++ == 0) clock.advance(Duration.ofHours(1)) else entries.compareAndUpdate(id, update)
                    error("the store is unreachable")
                }
            }
        val expiringFlow = OpenId4VpVerificationFlow(config, SdJwtVcCredentialVerifier(), expiring, clock)
        val started = expiringFlow.start(pid, FlowMode.SAME_DEVICE)
        val response = walletBody(started, source = expiringFlow)

        assertThatThrownBy { expiringFlow.handleWalletResponse(started.id, response) }
            .hasMessage("the store is unreachable")
        assertThat(attempts).isEqualTo(3)
        val left = checkNotNull(entries.get(started.id))
        assertThat(left.outcome).isNull()
        assertThat(left.responseCodeHash).isNull()
    }

    private fun assertReturnsAndReads(mode: FlowMode) {
        val started = storeFlow.start(pid, mode)

        val handled = storeFlow.handleWalletResponse(started.id, walletBody(started, source = storeFlow))

        val code = checkNotNull(handled.redirectUri).substringAfter("response_code=")
        val reader = checkNotNull(storeFlow.consumeResponseCode(started.id, code))
        assertThat(storeFlow.awaitOutcome(started.id, reader)).isEqualTo(handled.outcome)
    }
}
