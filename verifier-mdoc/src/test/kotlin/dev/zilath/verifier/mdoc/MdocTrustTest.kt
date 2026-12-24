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

import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.jwk.Curve
import com.nimbusds.jose.jwk.ECKey
import com.nimbusds.jose.jwk.JWK
import com.nimbusds.jose.jwk.KeyUse
import com.nimbusds.jose.jwk.OctetKeyPair
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator
import com.nimbusds.jose.util.Base64URL
import dev.zilath.verifier.core.CredentialFormat
import dev.zilath.verifier.core.IssuerTrustInput
import dev.zilath.verifier.core.MdocRequestBinding
import dev.zilath.verifier.core.RejectionReason
import dev.zilath.verifier.core.TrustDecision
import dev.zilath.verifier.core.TrustEvaluator
import dev.zilath.verifier.mdoc.MdocFixtures.BINDING
import dev.zilath.verifier.mdoc.MdocFixtures.DOC_TYPE
import dev.zilath.verifier.mdoc.MdocFixtures.NONCE
import dev.zilath.verifier.mdoc.MdocFixtures.assertRejected
import dev.zilath.verifier.mdoc.MdocFixtures.assertVerified
import dev.zilath.verifier.mdoc.MdocFixtures.context
import dev.zilath.verifier.mdoc.MdocFixtures.publicKeyOf
import dev.zilath.verifier.mdoc.MdocFixtures.trusted
import dev.zilath.verifier.mdoc.MdocFixtures.trusting
import dev.zilath.verifier.mdoc.MdocFixtures.verify
import kotlinx.io.bytestring.ByteString
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test
import org.multipaz.cbor.CborMap
import org.multipaz.crypto.X509Cert
import org.multipaz.crypto.X509CertChain
import java.math.BigInteger
import java.security.KeyPair
import java.security.interfaces.ECPublicKey
import java.security.spec.ECFieldFp
import java.time.Instant
import java.util.Base64

/** What the trust evaluator is asked, and what its answer is held to. */
class MdocTrustTest {
    private val wallet = TestWallet()
    private val response = wallet.deviceResponse(BINDING, NONCE)
    private val issuerKey = publicKeyOf(wallet.issuerCertificate)

    private fun assertRefusedBy(
        evaluator: TrustEvaluator,
        detail: String?,
    ) {
        assertVerified(verify(response, context(trusting(wallet))))
        assertRejected(verify(response, context(evaluator)), RejectionReason.UNTRUSTED_ISSUER, detail)
    }

    @Test
    fun `an untrusted issuer with no reason has no detail`() {
        assertRefusedBy({ TrustDecision.Untrusted() }, null)
    }

    @Test
    fun `the reason of the evaluator is cut to 200 characters and made printable`() {
        val reason = "first\r\nsecond" + "x".repeat(300)
        assertRefusedBy({ TrustDecision.Untrusted(reason) }, "first??second" + "x".repeat(187))
    }

    @Test
    fun `the evaluator gets the chain as base64 DER, with no issuer and no key id`() {
        val trust = MdocFixtures.RecordingTrust()
        verify(response, context(trust))
        val input = trust.inputs.single()
        val der = wallet.issuerCertificate.encoded.toByteArray()
        assertThat(input.certificateChain).containsExactly(Base64.getEncoder().encodeToString(der))
        assertThat(input.issuer).isNull()
        assertThat(input.keyId).isNull()
    }

    /** A certificate for the wallet's issuer key, signed by [ca]. */
    private fun certifiedBy(
        ca: TestCertificate,
        subject: String = "CN=Document signer",
    ): TestCertificate {
        val key = MdocFixtures.javaCertificate(wallet.issuerCertificate).publicKey
        return TestPki.certificate("Document signer", ca, ca = false, keys = KeyPair(key, null), subject = subject)
    }

    private fun presentedWith(vararg chain: TestCertificate): CborMap {
        val certificates = chain.map { X509Cert(ByteString(it.certificate.encoded)) }
        return wallet.deviceResponse(BINDING, NONCE, x5chainValue = X509CertChain(certificates).toDataItem())
    }

    @Test
    fun `a signer certified by a CA is accepted, whether the CA is sent and whichever of the two is the anchor`() {
        for (algorithm in listOf("EC", "RSA")) {
            val ca = TestPki.certificate("Issuer CA", keys = TestPki.keyPair(algorithm))
            val signer = certifiedBy(ca)
            for (presented in listOf(presentedWith(signer), presentedWith(signer, ca))) {
                for (anchor in listOf(ca, signer)) {
                    val anchors = listOf(X509TrustAnchor(anchor.certificate))
                    assertVerified(verify(presented, context(X509TrustEvaluator(anchors, MdocFixtures.CLOCK))))
                }
            }
        }
    }

    @Test
    fun `a CA with critical name constraints in the chain is refused, even by an evaluator that trusts it`() {
        val root = TestPki.certificate("Root")
        for (constraint in listOf(null, "O=Issuer")) {
            val ca = TestPki.certificate("CA", root, subject = "O=Issuer,CN=CA", permittedSubtree = constraint)
            val signer = certifiedBy(ca, "O=Issuer,CN=Document signer")
            for (anchor in listOf(root, signer)) {
                val trust = X509TrustEvaluator(listOf(X509TrustAnchor(anchor.certificate)), MdocFixtures.CLOCK)
                val sent = listOf(signer.encoded, ca.encoded)
                val input = IssuerTrustInput(null, null, sent, format = CredentialFormat.MDOC)
                assertThat(trust.evaluate(input)).isInstanceOf(TrustDecision.Trusted::class.java)
                val result = verify(presentedWith(signer, ca), context(trust))
                if (constraint == null) {
                    assertVerified(result)
                } else {
                    assertRejected(result, RejectionReason.INVALID_ISSUER_SIGNATURE, MdocPhrases.ISSUER_CERTIFICATE)
                }
            }
        }
    }

    @Test
    fun `the evaluator gets every certificate sent, signer first`() {
        val ca = TestPki.certificate("Issuer CA")
        val signer = certifiedBy(ca)
        val trust = MdocFixtures.RecordingTrust()
        verify(presentedWith(signer, ca), context(trust))
        assertThat(trust.inputs.single().certificateChain).containsExactly(signer.encoded, ca.encoded)
    }

    @Test
    fun `an evaluator that returns another key does not let this signer through`() {
        val another = publicKeyOf(TestWallet().issuerCertificate)
        val rsa = RSAKeyGenerator(2048).generate().toPublicJWK()
        val okp = OctetKeyPair.Builder(Curve.Ed25519, issuerKey.x).build()
        for (key in listOf<JWK>(another, mirrored(), rsa, okp)) {
            assertRefusedBy(trusted(listOf(key)), MdocPhrases.OTHER_KEY)
        }
    }

    /** The point with the same x and the opposite y, which is on the curve too. */
    private fun mirrored(): ECKey {
        val key = MdocFixtures.javaCertificate(wallet.issuerCertificate).publicKey as ECPublicKey
        val p = (key.params.curve.field as ECFieldFp).p
        val y = ECKey.encodeCoordinate(key.params.curve.field.fieldSize, p - key.w.affineY)
        assertThat(y).isNotEqualTo(issuerKey.y)
        return ECKey.Builder(issuerKey.curve, issuerKey.x, Base64URL(y.toString())).build()
    }

    @Test
    fun `an evaluator that returns no key is refused`() {
        assertRefusedBy(trusted(emptyList()), MdocPhrases.NO_ISSUER_KEYS)
    }

    @Test
    fun `the right key is accepted whatever else its JWK says, wherever it is in the list`() {
        val described =
            ECKey
                .Builder(issuerKey)
                .keyID("issuer-1")
                .keyUse(KeyUse.SIGNATURE)
                .algorithm(JWSAlgorithm.ES256)
                .build()
        assertVerified(verify(response, context(trusted(listOf(described)))))
        val another = publicKeyOf(TestWallet().issuerCertificate)
        assertVerified(verify(response, context(trusted(listOf(another, issuerKey)))))
    }

    @Test
    fun `a signer certificate other than the one trust was asked for is an internal error`() {
        val other = TestWallet().issuerCertificate.encoded.toByteArray()
        val verifier = MdocCredentialVerifier(OtherSignerEngine(certificate = { other }))
        assertVerified(verify(response, context(trusting(wallet))))
        assertRejected(
            verify(response, context(trusting(wallet)), verifier),
            RejectionReason.INTERNAL_ERROR,
            MdocPhrases.OTHER_CERTIFICATE,
        )
    }

    @Test
    fun `the curve and both coordinates of the key decide, each on its own`() {
        // No JWK can hold most of these points, which are not on the curve, so it is the signer that changes.
        val others =
            listOf<(SignerKey) -> SignerKey>(
                { it.copy(x = it.x + BigInteger.ONE) },
                { it.copy(y = it.y + BigInteger.ONE) },
                { it.copy(curve = Curve.P_384) },
            )
        assertVerified(verify(response, context(trusting(wallet)), MdocCredentialVerifier(OtherSignerEngine())))
        for (other in others) {
            assertRejected(
                verify(response, context(trusting(wallet)), MdocCredentialVerifier(OtherSignerEngine(key = other))),
                RejectionReason.UNTRUSTED_ISSUER,
                MdocPhrases.OTHER_KEY,
            )
        }
    }

    @Test
    fun `an issuer may vouch only for the types the evaluator says`() {
        for (types in listOf(setOf("another.type"), emptySet())) {
            assertRefusedBy(trusted(listOf(issuerKey), types), MdocPhrases.TYPE_NOT_AUTHORISED)
        }
        for (types in listOf(null, setOf(DOC_TYPE))) {
            assertVerified(verify(response, context(trusted(listOf(issuerKey), types))))
        }
    }

    @Test
    fun `a document of a type that was not requested is refused`() {
        val other = wallet.deviceResponse(BINDING, NONCE, docType = "eu.europa.ec.other.1")
        assertVerified(verify(response, context(trusting(wallet))))
        assertRejected(
            verify(other, context(trusting(wallet))),
            RejectionReason.UNSUPPORTED_FORMAT,
            MdocPhrases.OTHER_TYPE,
        )
        // Signed as it is sent: under a request for that type the very same response is accepted.
        val asRequested = BINDING.copy(docType = "eu.europa.ec.other.1")
        assertVerified(verify(other, context(trusting(wallet), binding = asRequested)))
    }

    /** The real engine, with another signer in what it verified: the one it read, unless told otherwise. */
    private class OtherSignerEngine(
        private val certificate: (ByteArray) -> ByteArray = { it },
        private val key: (SignerKey) -> SignerKey = { it },
    ) : MdocEngine {
        override fun read(deviceResponse: ByteArray): UnverifiedDocument {
            val document = MultipazMdocEngine().read(deviceResponse)
            return object : UnverifiedDocument by document {
                override fun verify(
                    binding: MdocRequestBinding,
                    nonce: String,
                    at: Instant,
                ): VerifiedDocument {
                    val verified = document.verify(binding, nonce, at)
                    return object : VerifiedDocument by verified {
                        override val signerCertificate: ByteArray = certificate(verified.signerCertificate)
                        override val signerKey: SignerKey = key(verified.signerKey)
                    }
                }
            }
        }
    }
}
