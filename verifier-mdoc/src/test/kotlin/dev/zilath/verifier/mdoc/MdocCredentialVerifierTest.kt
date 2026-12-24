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

import dev.zilath.verifier.core.CredentialStatus
import dev.zilath.verifier.core.MdocRequestBinding
import dev.zilath.verifier.core.PresentationLimits
import dev.zilath.verifier.core.RawPresentation
import dev.zilath.verifier.core.RejectionReason
import dev.zilath.verifier.core.RequestedClaims
import dev.zilath.verifier.core.TrustDecision
import dev.zilath.verifier.core.TrustEvaluator
import dev.zilath.verifier.core.VerificationContext
import dev.zilath.verifier.core.VerificationResult
import org.assertj.core.api.Assertions.assertThat
import org.assertj.core.api.Assertions.assertThatThrownBy
import org.junit.jupiter.api.Test
import org.multipaz.cbor.Bstr
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.CborArray
import org.multipaz.cbor.CborMap
import org.multipaz.cbor.DataItem
import org.multipaz.cbor.IndefLengthTstr
import org.multipaz.cbor.Tstr
import org.multipaz.cbor.Uint
import org.multipaz.cbor.toDataItem
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.X509CertChain
import java.time.Clock
import java.time.Instant
import java.time.ZoneOffset
import java.util.Base64

class MdocCredentialVerifierTest {
    private val binding =
        MdocRequestBinding(
            docType = "eu.europa.ec.av.1",
            clientId = "redirect_uri:https://verifier.example/response/tx1",
            responseUri = "https://verifier.example/response/tx1",
        )
    private val nonce = "nonce-of-transaction-1"
    private val wallet = TestWallet()

    /** Counts its calls, and trusts nobody: a response that gets as far as asking it ends there. */
    private class CountingTrustEvaluator : TrustEvaluator {
        var calls = 0

        override fun evaluate(issuerChain: dev.zilath.verifier.core.IssuerTrustInput): TrustDecision {
            calls++
            return TrustDecision.Untrusted(UNTRUSTED)
        }
    }

    private val trust = CountingTrustEvaluator()

    private fun context(
        mdocBinding: MdocRequestBinding? = binding,
        limits: PresentationLimits = PresentationLimits(),
    ) = VerificationContext(
        expectedNonce = nonce,
        expectedAudiences = setOf(binding.clientId),
        clock = Clock.fixed(Instant.parse("2026-12-20T12:00:00Z"), ZoneOffset.UTC),
        trustEvaluator = trust,
        statusChecker = { _, _ -> CredentialStatus.UNKNOWN },
        presentationLimits = limits,
        requestedClaims = RequestedClaims(listOf(AGE_CLAIM)),
        mdocBinding = mdocBinding,
    )

    private fun verify(
        encoded: String,
        ctx: VerificationContext = context(),
        verifier: MdocCredentialVerifier = MdocCredentialVerifier(),
    ): VerificationResult.Rejected {
        val asked = trust.calls
        val result = verifier.verify(RawPresentation.MdocPresentation(encoded), ctx)
        assertThat(trust.calls).isEqualTo(asked)
        return result as VerificationResult.Rejected
    }

    private fun verify(response: DataItem) = verify(response.base64Url())

    private fun assertRejected(
        result: VerificationResult.Rejected,
        reason: RejectionReason,
        detail: String,
    ) {
        assertThat(result.reason).isEqualTo(reason)
        assertThat(result.detail).isEqualTo(detail)
    }

    private fun valid(): CborMap = wallet.deviceResponse(binding, nonce)

    /** A response that passes every check before trust: trust is asked once, and says no. */
    private fun assertReachesTrust(
        encoded: String,
        ctx: VerificationContext = context(),
        verifier: MdocCredentialVerifier = MdocCredentialVerifier(),
    ) {
        val asked = trust.calls
        val result = verifier.verify(RawPresentation.MdocPresentation(encoded), ctx)
        assertThat(trust.calls).isEqualTo(asked + 1)
        assertRejected(result as VerificationResult.Rejected, RejectionReason.UNTRUSTED_ISSUER, UNTRUSTED)
    }

    private fun assertReachesTrust(response: DataItem) = assertReachesTrust(response.base64Url())

    @Test
    fun `a well-formed response passes every check before trust`() {
        assertReachesTrust(valid())
    }

    @Test
    fun `without the request binding nothing is verified`() {
        assertRejected(
            verify(valid().base64Url(), context(mdocBinding = null)),
            RejectionReason.INTERNAL_ERROR,
            MdocPhrases.NO_BINDING,
        )
    }

    @Test
    fun `an SD-JWT VC presentation is not an mdoc`() {
        val result = MdocCredentialVerifier().verify(RawPresentation.SdJwtVcPresentation("a.b.c~"), context())
        result as VerificationResult.Rejected
        assertRejected(result, RejectionReason.UNSUPPORTED_FORMAT, MdocPhrases.NOT_AN_MDOC)
    }

    @Test
    fun `the size limit is checked before anything is decoded, and its edge is accepted`() {
        val encoded = valid().base64Url()
        assertRejected(
            verify(encoded, context(limits = PresentationLimits(maxLength = encoded.length - 1))),
            RejectionReason.MALFORMED,
            MdocPhrases.TOO_LONG,
        )
        assertReachesTrust(encoded, context(limits = PresentationLimits(maxLength = encoded.length)))
        val engine = CountingEngine()
        verify("x".repeat(11), context(limits = PresentationLimits(maxLength = 10)), MdocCredentialVerifier(engine))
        assertThat(engine.calls).isZero()
    }

    @Test
    fun `the byte limit is checked before the response is decoded, and its edge is accepted`() {
        val bytes = Cbor.encode(valid())
        val encoded = valid().base64Url()
        assertRejected(
            verify(encoded, verifier = MdocCredentialVerifier(maxDeviceResponseBytes = bytes.size - 1)),
            RejectionReason.MALFORMED,
            MdocPhrases.TOO_LONG,
        )
        val atTheEdge = MdocCredentialVerifier(maxDeviceResponseBytes = bytes.size)
        assertReachesTrust(encoded, verifier = atTheEdge)
        val engine = CountingEngine()
        val tooMany = ByteArray(MdocCredentialVerifier.DEFAULT_MAX_DEVICE_RESPONSE_BYTES + 1)
        // Within the context's limit on the text, which is 1 MiB.
        val text = Base64.getUrlEncoder().withoutPadding().encodeToString(tooMany)
        assertRejected(
            verify(text, verifier = MdocCredentialVerifier(engine)),
            RejectionReason.MALFORMED,
            MdocPhrases.TOO_LONG,
        )
        assertThat(engine.calls).isZero()
        assertThatThrownBy { MdocCredentialVerifier(maxDeviceResponseBytes = 0) }
            .isInstanceOf(IllegalArgumentException::class.java)
    }

    @Test
    fun `text that is not base64url is malformed`() {
        val bytes = Cbor.encode(valid())
        for (encoded in listOf(Base64.getEncoder().encodeToString(bytes), "ab cd", "abc!")) {
            assertRejected(verify(encoded), RejectionReason.MALFORMED, MdocPhrases.NOT_BASE64URL)
        }
    }

    @Test
    fun `bytes that are not one CBOR item are malformed`() {
        val bytes = Cbor.encode(valid())
        val encoder = Base64.getUrlEncoder().withoutPadding()
        for (broken in listOf(ByteArray(0), bytes.copyOf(bytes.size - 1), bytes + 0x00)) {
            assertRejected(verify(encoder.encodeToString(broken)), RejectionReason.MALFORMED, MdocPhrases.NOT_CBOR)
        }
    }

    @Test
    fun `very deep nesting is malformed, not a stack overflow`() {
        val deep = ByteArray(101) { 0x81.toByte() } + 0x00
        val encoded = Base64.getUrlEncoder().withoutPadding().encodeToString(deep)
        assertRejected(verify(encoded), RejectionReason.MALFORMED, MdocPhrases.NESTED_TOO_DEEPLY)
        // Past the default byte limit, which would refuse it before the depth guard is reached.
        val muchDeeper = ByteArray(100_000) { 0x81.toByte() } + 0x00
        assertRejected(
            verify(
                Base64.getUrlEncoder().withoutPadding().encodeToString(muchDeeper),
                verifier = MdocCredentialVerifier(maxDeviceResponseBytes = muchDeeper.size),
            ),
            RejectionReason.MALFORMED,
            MdocPhrases.NESTED_TOO_DEEPLY,
        )
    }

    @Test
    fun `a response that is not a map with version, status and documents is malformed`() {
        val notADeviceResponse =
            listOf(
                CborArray(mutableListOf(), false),
                valid().with("version", null),
                valid().with("version", 1.toDataItem()),
                valid().with("status", null),
                valid().with("status", (-1).toDataItem()),
            )
        for (response in notADeviceResponse) {
            assertRejected(verify(response), RejectionReason.MALFORMED, MdocPhrases.NOT_A_DEVICE_RESPONSE)
        }
        assertRejected(verify(valid().with("documents", null)), RejectionReason.MALFORMED, MdocPhrases.NO_DOCUMENT)
        assertRejected(
            verify(valid().with("documents", CborArray(mutableListOf(), false))),
            RejectionReason.MALFORMED,
            MdocPhrases.NO_DOCUMENT,
        )
        assertRejected(verify(valid().with("documents", Tstr("x"))), RejectionReason.MALFORMED, MdocPhrases.NO_DOCUMENT)
    }

    private fun encoded(bytes: ByteArray) = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)

    @Test
    fun `a map key sent twice is malformed, at the top and inside the document`() {
        // The decoder would keep the second version, "1.0", and the response would pass.
        val secondVersion = Tstr("version") to Cbor.encode(Tstr("1.0"))
        val versionTwice = encodedMap(*valid().with("version", Tstr("2.0")).encodedPairs(), secondVersion)
        assertRejected(verify(encoded(versionTwice)), RejectionReason.MALFORMED, MdocPhrases.NOT_AS_ENCODED)
        val document = (valid().items.getValue(Tstr("documents")) as CborArray).items.single() as CborMap
        val secondDocType = Tstr("docType") to Cbor.encode(document.items.getValue(Tstr("docType")))
        val docTypeTwice = encodedMap(*document.encodedPairs(), secondDocType)
        val oneDocument = byteArrayOf(0x81.toByte()) + docTypeTwice
        val response = encodedMap(*valid().with("documents", null).encodedPairs(), Tstr("documents") to oneDocument)
        assertRejected(verify(encoded(response)), RejectionReason.MALFORMED, MdocPhrases.NOT_AS_ENCODED)
    }

    @Test
    fun `a key of indefinite length is malformed, wherever it is in the response`() {
        val document = (valid().items.getValue(Tstr("documents")) as CborArray).items.single() as CborMap
        val twin = IndefLengthTstr(listOf("docType")) to Cbor.encode(Tstr("another.doctype"))
        val oneDocument = byteArrayOf(0x81.toByte()) + encodedMap(*document.encodedPairs(), twin)
        val response = encodedMap(*valid().with("documents", null).encodedPairs(), Tstr("documents") to oneDocument)
        assertRejected(verify(encoded(response)), RejectionReason.MALFORMED, MdocPhrases.NOT_AS_ENCODED)
    }

    @Test
    fun `an item not in its shortest form is malformed too, which is what refusing a key sent twice costs`() {
        // Status 0 with a one-byte argument, 0x18 0x00, where the shortest form is 0x00.
        val bytes = Cbor.encode(valid())
        val status = Cbor.encode(Tstr("status")) + byteArrayOf(0x00)
        val at = bytes.indexOfSlice(status)
        check(at >= 0) { "the response has a status of 0" }
        val longer =
            bytes.copyOfRange(0, at + status.size - 1) + byteArrayOf(0x18, 0x00) +
                bytes.copyOfRange(at + status.size, bytes.size)
        assertRejected(verify(encoded(longer)), RejectionReason.MALFORMED, MdocPhrases.NOT_AS_ENCODED)
    }

    private fun ByteArray.indexOfSlice(slice: ByteArray): Int =
        (0..size - slice.size).firstOrNull { start -> slice.indices.all { this[start + it] == slice[it] } } ?: -1

    @Test
    fun `a member that is not expected is malformed, whether its name is text or not`() {
        assertRejected(verify(valid().with("extra", Tstr("x"))), RejectionReason.MALFORMED, MdocPhrases.UNKNOWN_MEMBER)
        val items = LinkedHashMap<DataItem, DataItem>(valid().items).apply { put(Uint(7UL), Tstr("x")) }
        assertRejected(verify(CborMap(items, false)), RejectionReason.MALFORMED, MdocPhrases.UNKNOWN_MEMBER)
    }

    @Test
    fun `only version 1_0 is supported`() {
        for (version in listOf("1.1", "1.00", "")) {
            assertRejected(
                verify(valid().with("version", Tstr(version))),
                RejectionReason.UNSUPPORTED_FORMAT,
                MdocPhrases.UNSUPPORTED_VERSION,
            )
        }
    }

    @Test
    fun `a status other than 0 is an error the wallet reports, not a presentation`() {
        val withError = valid().with("status", 10.toDataItem())
        assertRejected(verify(withError), RejectionReason.MALFORMED, MdocPhrases.ERROR_STATUS)
    }

    @Test
    fun `document errors, other kinds of document and a second document are not supported`() {
        val members = listOf("documentErrors", "zkDocuments", "encryptedDocuments", "otherDocuments")
        for (member in members) {
            assertRejected(
                verify(valid().with(member, CborArray(mutableListOf(), false))),
                RejectionReason.UNSUPPORTED_FORMAT,
                MdocPhrases.NOT_ONE_PLAIN_DOCUMENT,
            )
        }
        val document = (valid().items.getValue(Tstr("documents")) as CborArray).items.single()
        assertRejected(
            verify(valid().with("documents", CborArray(mutableListOf(document, document), false))),
            RejectionReason.UNSUPPORTED_FORMAT,
            MdocPhrases.NOT_ONE_PLAIN_DOCUMENT,
        )
    }

    @Test
    fun `a document the engine cannot parse is malformed, with a fixed phrase`() {
        assertRejected(
            verify(valid().with("documents", CborArray(mutableListOf(42.toDataItem()), false))),
            RejectionReason.MALFORMED,
            MdocPhrases.DOES_NOT_DECODE,
        )
        assertRejected(
            verify(valid().withDocument { it.with("issuerSigned", null) }),
            RejectionReason.MALFORMED,
            MdocPhrases.DOES_NOT_DECODE,
        )
    }

    @Test
    fun `an exception of the engine is a rejection, an error is not caught`() {
        val failing = MdocCredentialVerifier(ThrowingEngine(IllegalStateException("text from the presentation")))
        val result = verify(valid().base64Url(), verifier = failing)
        assertRejected(result, RejectionReason.MALFORMED, MdocPhrases.DOES_NOT_DECODE)
        val broken = MdocCredentialVerifier(ThrowingEngine(OutOfMemoryError()))
        assertThatThrownBy { broken.verify(RawPresentation.MdocPresentation(valid().base64Url()), context()) }
            .isInstanceOf(OutOfMemoryError::class.java)
    }

    @Test
    fun `the issuer signs with ES256, ES384 or ES512 on the curve its hash goes with`() {
        assertReachesTrust(TestWallet(EcCurve.P384).deviceResponse(binding, nonce))
        assertReachesTrust(TestWallet(EcCurve.P521).deviceResponse(binding, nonce))
        val refused =
            listOf(
                wallet.deviceResponse(binding, nonce, issuerAlgorithm = (-35).toDataItem()),
                TestWallet(EcCurve.P384).deviceResponse(binding, nonce, issuerAlgorithm = (-7).toDataItem()),
                TestWallet(EcCurve.P521).deviceResponse(binding, nonce, issuerAlgorithm = (-35).toDataItem()),
                // The fully specified forms of RFC 9864 name their curve, and EdDSA is not on the list.
                wallet.deviceResponse(binding, nonce, issuerAlgorithm = (-51).toDataItem()),
                TestWallet(EcCurve.P384).deviceResponse(binding, nonce, issuerAlgorithm = (-9).toDataItem()),
                TestWallet(EcCurve.P521).deviceResponse(binding, nonce, issuerAlgorithm = (-51).toDataItem()),
                TestWallet(EcCurve.ED25519).deviceResponse(binding, nonce, issuerAlgorithm = (-8).toDataItem()),
                wallet.deviceResponse(binding, nonce, issuerAlgorithm = null),
                wallet.deviceResponse(binding, nonce, issuerAlgorithm = Tstr("ES256")),
                // Narrowed to an Int, as Multipaz narrows it, this would read as -7.
                wallet.deviceResponse(binding, nonce, issuerAlgorithm = (-7L - (1L shl 32)).toDataItem()),
                // Read as a Long, as Multipaz reads it, this positive value would be -7 too.
                wallet.deviceResponse(binding, nonce, issuerAlgorithm = Uint(ULong.MAX_VALUE - 6UL)),
                wallet.deviceResponse(binding, nonce, issuerAlgorithm = 7.toDataItem()),
            )
        for (response in refused) {
            assertRejected(verify(response), RejectionReason.INVALID_ISSUER_SIGNATURE, MdocPhrases.ISSUER_ALGORITHM)
        }
    }

    @Test
    fun `the certificate chain is read from either header, as one certificate or an array`() {
        assertReachesTrust(wallet.deviceResponse(binding, nonce, x5chain = X5chainPlace.PROTECTED))
        val other = TestWallet().issuerCertificate
        val asArray = X509CertChain(listOf(wallet.issuerCertificate, other)).toDataItem()
        assertThat(asArray).isInstanceOf(CborArray::class.java)
        assertReachesTrust(wallet.deviceResponse(binding, nonce, x5chainValue = asArray))
    }

    @Test
    fun `an issuer signature with no certificate chain, or one that does not decode, is malformed`() {
        assertRejected(
            verify(wallet.deviceResponse(binding, nonce, x5chain = X5chainPlace.NONE)),
            RejectionReason.MALFORMED,
            MdocPhrases.NO_ISSUER_CHAIN,
        )
        val notACertificate = Bstr(byteArrayOf(0x30, 0x03, 0x02, 0x01, 0x01))
        val garbage = wallet.deviceResponse(binding, nonce, x5chainValue = notACertificate)
        assertRejected(verify(garbage), RejectionReason.MALFORMED, MdocPhrases.ISSUER_CERTIFICATE_DOES_NOT_DECODE)
    }

    @Test
    fun `a response built with no algorithm carries none, so the missing cases test a missing alg`() {
        val engine = MultipazMdocEngine()
        val noIssuerAlgorithm = engine.read(Cbor.encode(wallet.deviceResponse(binding, nonce, issuerAlgorithm = null)))
        assertThat(noIssuerAlgorithm.issuerAlgorithm).isNull()
        val noDeviceAlgorithm = engine.read(Cbor.encode(wallet.deviceResponse(binding, nonce, deviceAlgorithm = null)))
        assertThat((noDeviceAlgorithm.deviceAuthentication as DeviceAuthentication.Signature).algorithm).isNull()
    }

    @Test
    fun `a certificate chain in both headers is refused, since the two could differ`() {
        assertRejected(
            verify(wallet.deviceResponse(binding, nonce, x5chain = X5chainPlace.BOTH)),
            RejectionReason.MALFORMED,
            MdocPhrases.CHAIN_TWICE,
        )
    }

    @Test
    fun `the signer's certificate is read as Multipaz reads it, so PEM text and stray bytes are refused`() {
        val der = wallet.issuerCertificate.encoded.toByteArray()
        val pem =
            "-----BEGIN CERTIFICATE-----\n" + Base64.getMimeEncoder().encodeToString(der) +
                "\n-----END CERTIFICATE-----\n"
        for (certificate in listOf(pem.toByteArray(), der + byteArrayOf(0x05, 0x00, 0x00))) {
            assertRejected(
                verify(wallet.deviceResponse(binding, nonce, x5chainValue = Bstr(certificate))),
                RejectionReason.MALFORMED,
                MdocPhrases.ISSUER_CERTIFICATE_DOES_NOT_DECODE,
            )
        }
    }

    @Test
    fun `a document with no device signature, or with a MAC, is refused`() {
        assertRejected(
            verify(wallet.deviceResponse(binding, nonce, deviceAuth = DeviceAuthKind.NONE)),
            RejectionReason.INVALID_KEY_BINDING,
            MdocPhrases.NO_DEVICE_SIGNATURE,
        )
        for (kind in listOf(DeviceAuthKind.MAC, DeviceAuthKind.SIGNATURE_AND_MAC)) {
            assertRejected(
                verify(wallet.deviceResponse(binding, nonce, deviceAuth = kind)),
                RejectionReason.INVALID_KEY_BINDING,
                MdocPhrases.DEVICE_MAC,
            )
        }
    }

    @Test
    fun `the device signs with ES256, ES384 or ES512 on the curve of its key`() {
        assertReachesTrust(wallet.deviceResponse(binding, nonce, deviceCurve = EcCurve.P384))
        val refused =
            listOf(
                wallet.deviceResponse(binding, nonce, deviceAlgorithm = (-35).toDataItem()),
                wallet.deviceResponse(binding, nonce, deviceCurve = EcCurve.P384, deviceAlgorithm = (-7).toDataItem()),
                wallet.deviceResponse(binding, nonce, deviceAlgorithm = (-51).toDataItem()),
                wallet.deviceResponse(binding, nonce, deviceAlgorithm = Uint(ULong.MAX_VALUE - 6UL)),
                wallet.deviceResponse(binding, nonce, deviceAlgorithm = null),
                wallet.deviceResponse(
                    binding,
                    nonce,
                    deviceCurve = EcCurve.ED25519,
                    deviceAlgorithm = (-8).toDataItem(),
                ),
            )
        for (response in refused) {
            assertRejected(verify(response), RejectionReason.INVALID_KEY_BINDING, MdocPhrases.DEVICE_ALGORITHM)
        }
    }

    @Test
    fun `no cut and no changed byte of a response is accepted or makes the verifier throw`() {
        val response = valid()
        val bytes = Cbor.encode(response)
        val anchor = X509TrustAnchor(MdocFixtures.javaCertificate(wallet.issuerCertificate))
        val pinned = X509TrustEvaluator(listOf(anchor), context().clock)
        val ctx = context().copy(trustEvaluator = pinned)
        val verifier = MdocCredentialVerifier()

        fun verifyBytes(broken: ByteArray) = verifier.verify(RawPresentation.MdocPresentation(encoded(broken)), ctx)
        MdocFixtures.assertVerified(verifyBytes(bytes))
        for (length in 0 until bytes.size) {
            assertThat(verifyBytes(bytes.copyOf(length)))
                .`as`("cut at %s", length)
                .isInstanceOf(VerificationResult.Rejected::class.java)
        }
        for (index in bytes.indices) {
            val changed = bytes.copyOf().also { it[index] = (it[index].toInt() xor 0xFF).toByte() }
            assertThat(verifyBytes(changed))
                .`as`("changed byte %s", index)
                .isInstanceOf(VerificationResult.Rejected::class.java)
        }
    }

    private class CountingEngine : MdocEngine {
        var calls = 0

        override fun read(deviceResponse: ByteArray): UnverifiedDocument {
            calls++
            return MultipazMdocEngine().read(deviceResponse)
        }
    }

    private class ThrowingEngine(
        private val failure: Throwable,
    ) : MdocEngine {
        override fun read(deviceResponse: ByteArray): UnverifiedDocument = throw failure
    }

    private companion object {
        const val UNTRUSTED = "counting evaluator"
        val AGE_CLAIM = MdocFixtures.claim("eu.europa.ec.av.1", "age_over_18")
    }
}
