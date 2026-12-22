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
package dev.zilath.verifier.mdoc

import dev.zilath.verifier.core.RawPresentation
import dev.zilath.verifier.core.VerificationResult
import dev.zilath.verifier.mdoc.MdocFixtures.BINDING
import dev.zilath.verifier.mdoc.MdocFixtures.NONCE
import dev.zilath.verifier.mdoc.MdocFixtures.NOW
import dev.zilath.verifier.mdoc.MdocFixtures.assertVerified
import dev.zilath.verifier.mdoc.MdocFixtures.context
import dev.zilath.verifier.mdoc.MdocFixtures.requested
import dev.zilath.verifier.mdoc.MdocFixtures.trusted
import dev.zilath.verifier.mdoc.MdocFixtures.trusting
import dev.zilath.verifier.mdoc.MdocFixtures.verify
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test
import org.multipaz.cbor.Tstr

/** A rejection's detail reaches the log: it must be one of the phrases written here, never built. */
class MdocPhrasesTest {
    private val wallet = TestWallet()
    private val response = wallet.deviceResponse(BINDING, NONCE)

    private val phrases: Set<String> =
        MdocPhrases::class.java.declaredFields
            .filter { it.type == String::class.java }
            .map { it.get(null) as String }
            .toSet()

    @Test
    fun `the detail of every family of rejection is a fixed phrase`() {
        val sound = context(trusting(wallet))
        assertVerified(verify(response, sound))
        val verifier = MdocCredentialVerifier()
        val rejections =
            listOf(
                verifier.verify(RawPresentation.SdJwtVcPresentation("a.b.c~"), sound),
                verify(response, context(trusting(wallet), binding = null)),
                verify(response, context(trusting(wallet), requested = null)),
                verifier.verify(RawPresentation.MdocPresentation("not base64url!"), sound),
                verify(Tstr("text from the presentation"), sound),
                verify(response.with("version", Tstr("text from the presentation")), sound),
                verify(wallet.deviceResponse(BINDING, NONCE, deviceAuth = DeviceAuthKind.MAC), sound),
                verify(response, context(trusted(emptyList()))),
                verify(wallet.deviceResponse(BINDING, "another nonce"), sound),
                verify(response, context(trusting(wallet), at = NOW.plusSeconds(YEAR))),
                verify(wallet.deviceResponse(BINDING, NONCE, msoVersion = "text from the presentation"), sound),
                verify(wallet.deviceResponse(BINDING, NONCE, msoDocType = "text from the presentation"), sound),
                verify(wallet.deviceResponse(BINDING, NONCE, status = Tstr("text from the presentation")), sound),
                verify(response, context(trusting(wallet), requested = requested("text_of_the_request"))),
            )
        for (result in rejections) {
            assertThat(result).isInstanceOf(VerificationResult.Rejected::class.java)
            assertThat((result as VerificationResult.Rejected).detail).isIn(phrases)
        }
    }

    private companion object {
        const val YEAR = 365L * 24 * 3600
    }
}
