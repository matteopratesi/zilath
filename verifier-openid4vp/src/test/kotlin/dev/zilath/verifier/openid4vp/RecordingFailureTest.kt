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

    private fun assertReturnsAndReads(mode: FlowMode) {
        val started = storeFlow.start(pid, mode)

        val handled = storeFlow.handleWalletResponse(started.id, walletBody(started, source = storeFlow))

        val code = checkNotNull(handled.redirectUri).substringAfter("response_code=")
        val reader = checkNotNull(storeFlow.consumeResponseCode(started.id, code))
        assertThat(storeFlow.awaitOutcome(started.id, reader)).isEqualTo(handled.outcome)
    }
}
