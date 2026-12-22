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
import dev.zilath.verifier.core.RequestedClaims
import dev.zilath.verifier.core.VerificationResult
import dev.zilath.verifier.mdoc.MdocFixtures.AGE
import dev.zilath.verifier.mdoc.MdocFixtures.DOC_TYPE
import dev.zilath.verifier.mdoc.MdocFixtures.assertRejected
import dev.zilath.verifier.mdoc.MdocFixtures.assertVerified
import dev.zilath.verifier.mdoc.MdocFixtures.requested
import dev.zilath.verifier.mdoc.MdocFixtures.resource
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.jupiter.api.Test
import java.time.Clock
import java.time.Instant
import java.time.ZoneOffset

/**
 * A response of the AltID app, against the request it answers: the README next to it says where it
 * comes from. It is the one device signature in these tests that a wallet made.
 */
class AltIdStableTestResponseTest {
    private val received: Map<String, String> =
        resource("dev/zilath/verifier/mdoc/altid-stabletest-2026-12-18/response.txt")
            .lines()
            .filter { '=' in it }
            .associate { it.substringBefore('=') to it.substringAfter('=') }

    private val deviceResponse =
        Json
            .parseToJsonElement(received.getValue("vp_token"))
            .jsonObject
            .getValue("proof_of_age")
            .jsonArray
            .single()
            .jsonPrimitive
            .content

    private val nonce = received.getValue("nonce")
    private val binding = MdocRequestBinding(DOC_TYPE, received.getValue("clientId"), received.getValue("responseUri"))
    private val issuer = X509TrustAnchor.fromPem(resource("trust/altid-test-issuer.pem"), setOf(DOC_TYPE))

    private fun result(
        at: String = "2026-12-18T12:00:00Z",
        anchors: List<X509TrustAnchor> = issuer,
        binding: MdocRequestBinding = this.binding,
        nonce: String = this.nonce,
        requested: RequestedClaims = requested(AGE),
    ): VerificationResult {
        val instant = Instant.parse(at)
        val trust = X509TrustEvaluator(anchors, Clock.fixed(instant, ZoneOffset.UTC))
        val ctx = MdocFixtures.context(trust, requested, binding, nonce, instant)
        return MdocCredentialVerifier().verify(RawPresentation.MdocPresentation(deviceResponse), ctx)
    }

    @Test
    fun `the response of the app is accepted against the test issuer of the guide`() {
        assertVerified(result(), """{"eu.europa.ec.av.1":{"age_over_18":true}}""")
    }

    @Test
    fun `it answers its own request and no other`() {
        val others =
            listOf(
                result(nonce = "another nonce"),
                result(binding = binding.copy(clientId = "redirect_uri:https://verifier.example/r")),
                result(binding = binding.copy(responseUri = "https://verifier.example/r")),
                result(binding = binding.copy(responseEncryptionKeyThumbprint = "A".repeat(43))),
            )
        for (other in others) {
            assertRejected(other, RejectionReason.INVALID_KEY_BINDING, MdocPhrases.DEVICE_SIGNATURE)
        }
    }

    @Test
    fun `it is accepted from the first to the last instant of its validity`() {
        assertVerified(result(at = "2026-12-18T00:00:00Z"))
        assertVerified(result(at = "2027-01-17T00:00:00Z"))
        val before = result(at = "2026-12-17T23:59:59Z")
        assertRejected(before, RejectionReason.NOT_YET_VALID, MdocPhrases.NOT_YET_VALID)
        assertRejected(result(at = "2027-01-17T00:00:01Z"), RejectionReason.EXPIRED, MdocPhrases.EXPIRED)
    }

    @Test
    fun `another issuer on the list does not vouch for it`() {
        val another = listOf(X509TrustAnchor(MdocFixtures.javaCertificate(TestWallet().issuerCertificate)))
        assertRejected(
            result(anchors = another),
            RejectionReason.UNTRUSTED_ISSUER,
            "the issuer certificate chain is not trusted",
        )
    }

    @Test
    fun `an element it does not carry leaves the request unanswered`() {
        val result = result(requested = requested("age_over_21"))
        assertRejected(result, RejectionReason.QUERY_NOT_SATISFIED, MdocPhrases.NOT_WHAT_WAS_REQUESTED)
    }
}
