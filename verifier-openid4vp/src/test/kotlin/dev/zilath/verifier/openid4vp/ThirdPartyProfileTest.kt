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

import com.nimbusds.jose.jwk.ECKey
import dev.zilath.verifier.core.RejectionReason
import dev.zilath.verifier.core.SdJwtVcCredentialVerifier
import kotlinx.serialization.json.JsonObject
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test

/** What a profile written outside the library can do with a response it cannot decode. */
class ThirdPartyProfileTest : FlowTestSupport() {
    private val strict =
        object : WalletProfile by ArfBaselineProfile {
            override fun decodeWalletResponse(
                body: DirectPostBody,
                config: RelyingPartyConfiguration,
                transactionKey: ECKey?,
            ): JsonObject = throw MalformedWalletResponseException("secret ${body.parameters["vp_token"]}")
        }

    @Test
    fun `a response a profile cannot decode is rejected as malformed, without the profile's message`() {
        val strictFlow =
            OpenId4VpVerificationFlow.withInMemoryStore(
                config.copy(profile = strict),
                SdJwtVcCredentialVerifier(),
                clock,
            )
        val started = strictFlow.start(PresentationRequest.forTestPid("urn:zilath:test:entitlement"))

        val handled = strictFlow.handleWalletResponse(started.id, DirectPostBody(mapOf("vp_token" to "x")))

        assertThat(handled.outcome)
            .isEqualTo(
                FlowOutcome.Rejected(RejectionReason.MALFORMED, "the wallet response could not be decoded"),
            )
    }
}
