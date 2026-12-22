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

import com.nimbusds.jose.jwk.Curve
import com.nimbusds.jose.jwk.ECKey
import com.nimbusds.jose.jwk.JWK
import dev.zilath.verifier.core.ClaimPathSegment
import dev.zilath.verifier.core.CredentialStatus
import dev.zilath.verifier.core.IssuerTrustInput
import dev.zilath.verifier.core.MdocRequestBinding
import dev.zilath.verifier.core.RawPresentation
import dev.zilath.verifier.core.RejectionReason
import dev.zilath.verifier.core.RequestedClaim
import dev.zilath.verifier.core.RequestedClaims
import dev.zilath.verifier.core.TrustDecision
import dev.zilath.verifier.core.TrustEvaluator
import dev.zilath.verifier.core.VerificationContext
import dev.zilath.verifier.core.VerificationResult
import kotlinx.serialization.json.Json
import org.assertj.core.api.Assertions.assertThat
import org.multipaz.cbor.DataItem
import org.multipaz.crypto.X509Cert
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.interfaces.ECPublicKey
import java.time.Clock
import java.time.Instant
import java.time.ZoneOffset

/** The request, the clock and the outcomes the tests of a whole verification share. */
internal object MdocFixtures {
    const val DOC_TYPE = "eu.europa.ec.av.1"
    const val AGE = "age_over_18"
    const val NONCE = "nonce-of-transaction-1"
    val NOW: Instant = Instant.parse("2026-12-20T12:00:00Z")
    val CLOCK: Clock = Clock.fixed(NOW, ZoneOffset.UTC)
    val BINDING =
        MdocRequestBinding(
            docType = DOC_TYPE,
            clientId = "redirect_uri:https://verifier.example/response/tx1",
            responseUri = "https://verifier.example/response/tx1",
        )

    fun resource(name: String): String =
        requireNotNull(javaClass.classLoader.getResourceAsStream(name)) { name }.use { String(it.readBytes()) }

    fun claim(
        namespace: String,
        element: String,
    ) = RequestedClaim(listOf(ClaimPathSegment.Key(namespace), ClaimPathSegment.Key(element)))

    fun requested(vararg elements: String) = RequestedClaims(elements.map { claim(DOC_TYPE, it) })

    fun javaCertificate(certificate: X509Cert): X509Certificate =
        CertificateFactory
            .getInstance("X.509")
            .generateCertificate(certificate.encoded.toByteArray().inputStream()) as X509Certificate

    fun publicKeyOf(certificate: X509Cert): ECKey {
        val key = javaCertificate(certificate).publicKey as ECPublicKey
        return ECKey.Builder(Curve.forECParameterSpec(key.params), key).build()
    }

    fun trusted(
        keys: List<JWK>,
        types: Set<String>? = null,
    ) = TrustEvaluator { TrustDecision.Trusted(keys, types) }

    /** Trusts the key of [wallet]'s issuer. */
    fun trusting(wallet: TestWallet) = trusted(listOf(publicKeyOf(wallet.issuerCertificate)))

    fun context(
        trust: TrustEvaluator,
        requested: RequestedClaims? = requested(AGE),
        binding: MdocRequestBinding? = BINDING,
        nonce: String = NONCE,
        at: Instant = NOW,
    ) = VerificationContext(
        expectedNonce = nonce,
        expectedAudiences = setOf(BINDING.clientId),
        clock = Clock.fixed(at, ZoneOffset.UTC),
        trustEvaluator = trust,
        statusChecker = { _, _ -> CredentialStatus.UNKNOWN },
        requestedClaims = requested,
        mdocBinding = binding,
    )

    fun verify(
        response: DataItem,
        ctx: VerificationContext,
        verifier: MdocCredentialVerifier = MdocCredentialVerifier(),
    ): VerificationResult = verifier.verify(RawPresentation.MdocPresentation(response.base64Url()), ctx)

    /** The claims of an accepted response must be exactly [json]. */
    fun assertVerified(
        result: VerificationResult,
        json: String = """{"$DOC_TYPE":{"$AGE":true}}""",
    ) {
        assertThat(result).isInstanceOf(VerificationResult.Verified::class.java)
        val claims = (result as VerificationResult.Verified).claims.claims
        assertThat(claims).isEqualTo(Json.parseToJsonElement(json))
    }

    fun assertRejected(
        result: VerificationResult,
        reason: RejectionReason,
        detail: String?,
    ) {
        assertThat(result).isEqualTo(VerificationResult.Rejected(reason, detail))
    }

    /** Records what trust was asked, and answers with [decision]. */
    class RecordingTrust(
        private val decision: TrustDecision = TrustDecision.Untrusted("recording evaluator"),
    ) : TrustEvaluator {
        val inputs = mutableListOf<IssuerTrustInput>()

        override fun evaluate(issuerChain: IssuerTrustInput): TrustDecision {
            inputs += issuerChain
            return decision
        }
    }
}
