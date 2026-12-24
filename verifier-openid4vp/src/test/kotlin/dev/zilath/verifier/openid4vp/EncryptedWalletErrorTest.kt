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

import com.nimbusds.jose.EncryptionMethod
import com.nimbusds.jose.JWEAlgorithm
import com.nimbusds.jose.JWEHeader
import com.nimbusds.jose.JWEObject
import com.nimbusds.jose.Payload
import com.nimbusds.jose.crypto.ECDHEncrypter
import com.nimbusds.jwt.SignedJWT
import dev.zilath.verifier.core.RejectionReason
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test

/** An authorization error a wallet sends inside the encrypted response (OpenID4VP 1.0 §8.3). */
class EncryptedWalletErrorTest : FlowTestSupport() {
    private val pid = PresentationRequest.forTestPid("urn:zilath:test:entitlement")

    private fun encrypted(
        started: StartedTransaction,
        vararg members: Pair<String, JsonElement>,
    ): DirectPostBody {
        val claims = SignedJWT.parse(checkNotNull(flow.requestJwtFor(started.id))).jwtClaimsSet
        val key = advertisedEncryptionKey(claims.getJSONObjectClaim("client_metadata")).toECKey()
        val payload = JsonObject(mapOf("state" to JsonPrimitive(started.id.value)) + members)
        val jwe =
            JWEObject(JWEHeader(JWEAlgorithm.ECDH_ES, EncryptionMethod.A256GCM), Payload(payload.toString()))
        jwe.encrypt(ECDHEncrypter(key))
        return DirectPostBody(mapOf("response" to jwe.serialize()))
    }

    private val declined = "error" to JsonPrimitive("access_denied")

    @Test
    fun `an encrypted error is recorded as the wallet error it is, and the same-device user returns`() {
        val started = flow.start(pid, FlowMode.SAME_DEVICE)
        val body = encrypted(started, declined, "error_description" to JsonPrimitive("the holder declined"))

        val handled = flow.handleWalletResponse(started.id, body)

        val expected = FlowOutcome.WalletErrorAcknowledged("access_denied", "the holder declined")
        assertThat(handled.outcome).isEqualTo(expected)
        val code = checkNotNull(handled.redirectUri).substringAfter("response_code=")
        val reader = checkNotNull(flow.consumeResponseCode(started.id, code))
        assertThat(flow.awaitOutcome(started.id, reader)).isEqualTo(expected)
    }

    @Test
    fun `an encrypted error is bounded as one sent in clear`() {
        val started = flow.start(pid)
        val body =
            encrypted(
                started,
                "error" to JsonPrimitive("x".repeat(65)),
                "error_description" to JsonPrimitive("line\n" + "d".repeat(400)),
            )

        val outcome = flow.handleWalletResponse(started.id, body).outcome as FlowOutcome.WalletErrorAcknowledged

        assertThat(outcome.error).isEqualTo(FlowOutcome.WalletErrorAcknowledged.MALFORMED_ERROR)
        assertThat(outcome.description).isEqualTo("line?" + "d".repeat(251))
    }

    @Test
    fun `an error that is not a string is no error response`() {
        val started = flow.start(pid)
        val body = encrypted(started, "error" to JsonPrimitive(1))

        val outcome = flow.handleWalletResponse(started.id, body).outcome

        assertThat((outcome as FlowOutcome.Rejected).reason).isEqualTo(RejectionReason.MALFORMED)
    }

    @Test
    fun `a response with a presentation is judged by it, whatever else it says`() {
        val started = flow.start(pid)
        val body = encrypted(started, declined, "vp_token" to JsonObject(emptyMap()))

        val outcome = flow.handleWalletResponse(started.id, body).outcome

        assertThat((outcome as FlowOutcome.Rejected).reason).isEqualTo(RejectionReason.MALFORMED)
    }

    @Test
    fun `an encrypted error for another transaction is malformed`() {
        val started = flow.start(pid)
        val body = encrypted(started, declined, "state" to JsonPrimitive("another"))

        val outcome = flow.handleWalletResponse(started.id, body).outcome

        assertThat((outcome as FlowOutcome.Rejected).reason).isEqualTo(RejectionReason.MALFORMED)
    }
}
