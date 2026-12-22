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

import dev.zilath.verifier.core.MdocRequestBinding
import dev.zilath.verifier.core.RawPresentation
import dev.zilath.verifier.core.RejectionReason
import dev.zilath.verifier.core.VerificationResult
import dev.zilath.verifier.mdoc.MdocFixtures.DOC_TYPE
import dev.zilath.verifier.mdoc.MdocFixtures.assertRejected
import dev.zilath.verifier.mdoc.MdocFixtures.resource
import org.junit.jupiter.api.Test
import java.time.Clock
import java.time.Instant
import java.time.ZoneOffset
import java.util.Base64

/**
 * The example of Appendix F of the AltID guide: the README next to it says what is known of it. The
 * response is good up to the device signature, which is not one over the request printed with it.
 */
class AppendixFVectorTest {
    private val deviceResponse = resource("dev/zilath/verifier/mdoc/altid-guide-appendix-f/vp-token.txt").trim()

    private val responseUri =
        "https://verifier-backend.ageverification.dev/wallet/direct_post/" +
            "ktTY6nFkVdv2oAmkqt6pAEQQAUiPY8PlCjRrhHW36AQrrIYtOfREVxIOKJrPw0JTEAP9H_0WJ3xhw2-qyrKUng"
    private val binding = MdocRequestBinding(DOC_TYPE, "redirect_uri:$responseUri", responseUri)

    /** The certificate in the response: it is not the test issuer of Table 13 of the guide. */
    private val signer: List<X509TrustAnchor> =
        MultipazMdocEngine().read(Base64.getUrlDecoder().decode(deviceResponse)).issuerCertificateChain.let {
            X509TrustAnchor.fromPem(
                "-----BEGIN CERTIFICATE-----\n" + Base64.getMimeEncoder().encodeToString(it.single()) +
                    "\n-----END CERTIFICATE-----\n",
            )
        }

    private fun result(
        at: String = "2026-04-20T10:00:00Z",
        anchors: List<X509TrustAnchor> = signer,
    ): VerificationResult {
        val instant = Instant.parse(at)
        val trust = X509TrustEvaluator(anchors, Clock.fixed(instant, ZoneOffset.UTC))
        val nonce = "0493288b-478e-4aef-beb2-f71931fc2603"
        val ctx = MdocFixtures.context(trust, binding = binding, nonce = nonce, at = instant)
        return MdocCredentialVerifier().verify(RawPresentation.MdocPresentation(deviceResponse), ctx)
    }

    @Test
    fun `it passes every check up to the device signature, at both ends of its validity too`() {
        for (at in listOf("2026-04-07T00:00:00Z", "2026-04-20T10:00:00Z", "2026-05-07T00:00:00Z")) {
            assertRejected(result(at), RejectionReason.INVALID_KEY_BINDING, MdocPhrases.DEVICE_SIGNATURE)
        }
    }

    @Test
    fun `outside its validity it is refused for that, before the device signature`() {
        val before = result(at = "2026-04-06T23:59:59Z")
        assertRejected(before, RejectionReason.NOT_YET_VALID, MdocPhrases.NOT_YET_VALID)
        assertRejected(result(at = "2026-05-07T00:00:01Z"), RejectionReason.EXPIRED, MdocPhrases.EXPIRED)
    }

    @Test
    fun `its issuer is not the test issuer of Table 13, and its certificate is trusted only while valid`() {
        val testIssuer = X509TrustAnchor.fromPem(resource("trust/altid-test-issuer.pem"))
        // The certificate in the response runs from 2025-06-18 to 2026-06-18.
        for (untrusted in listOf(result(anchors = testIssuer), result(at = "2026-06-19T00:00:00Z"))) {
            assertRejected(untrusted, RejectionReason.UNTRUSTED_ISSUER, "the issuer certificate chain is not trusted")
        }
    }
}
