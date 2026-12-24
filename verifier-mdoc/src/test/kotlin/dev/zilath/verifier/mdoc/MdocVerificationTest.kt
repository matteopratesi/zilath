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

import com.nimbusds.jose.util.Base64URL
import dev.zilath.verifier.core.ClaimPathSegment
import dev.zilath.verifier.core.RejectionReason
import dev.zilath.verifier.core.RequestedClaim
import dev.zilath.verifier.core.RequestedClaims
import dev.zilath.verifier.core.VerificationContext
import dev.zilath.verifier.mdoc.MdocFixtures.AGE
import dev.zilath.verifier.mdoc.MdocFixtures.BINDING
import dev.zilath.verifier.mdoc.MdocFixtures.DOC_TYPE
import dev.zilath.verifier.mdoc.MdocFixtures.NONCE
import dev.zilath.verifier.mdoc.MdocFixtures.NOW
import dev.zilath.verifier.mdoc.MdocFixtures.assertRejected
import dev.zilath.verifier.mdoc.MdocFixtures.assertVerified
import dev.zilath.verifier.mdoc.MdocFixtures.context
import dev.zilath.verifier.mdoc.MdocFixtures.trusting
import dev.zilath.verifier.mdoc.MdocFixtures.verify
import org.assertj.core.api.Assertions.assertThat
import org.assertj.core.api.Assertions.assertThatThrownBy
import org.junit.jupiter.api.Test
import org.multipaz.cbor.Bstr
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.CborArray
import org.multipaz.cbor.CborMap
import org.multipaz.cbor.IndefLengthBstr
import org.multipaz.cbor.Nint
import org.multipaz.cbor.Simple
import org.multipaz.cbor.Tagged
import org.multipaz.cbor.Tstr
import org.multipaz.cbor.Uint
import org.multipaz.cbor.toDataItem
import org.multipaz.cose.Cose
import org.multipaz.crypto.EcCurve
import java.security.MessageDigest
import java.time.Instant
import java.util.concurrent.CancellationException
import kotlin.time.toJavaInstant

/** A whole verification: acceptance, the binding to the request, the validity in time, the caller's own mistakes. */
class MdocVerificationTest {
    private val wallet = TestWallet()
    private val response = wallet.deviceResponse(BINDING, NONCE)

    private fun ctx() = context(trusting(wallet))

    /** [flawed] is refused under [ctx], where the response without the defect is accepted. */
    private fun assertRefused(
        reason: RejectionReason,
        detail: String,
        flawed: CborMap,
        ctx: VerificationContext = ctx(),
    ) {
        assertVerified(verify(response, ctx))
        assertRejected(verify(flawed, ctx), reason, detail)
    }

    @Test
    fun `a valid response hands over the requested element and nothing else`() {
        assertVerified(verify(response, ctx()), """{"$DOC_TYPE":{"$AGE":true}}""")
    }

    @Test
    fun `a false value is a verified answer, not a rejection`() {
        val minor = issuerItems(mapOf(DOC_TYPE to mapOf(AGE to Simple.FALSE)))
        val result = verify(wallet.deviceResponse(BINDING, NONCE, items = minor), ctx())
        assertVerified(result, """{"$DOC_TYPE":{"$AGE":false}}""")
    }

    @Test
    fun `P-384 and P-521 are accepted for the issuer and the device`() {
        for (curve in listOf(EcCurve.P384, EcCurve.P521)) {
            val other = TestWallet(curve)
            val presented = other.deviceResponse(BINDING, NONCE, deviceCurve = curve)
            assertVerified(verify(presented, context(trusting(other))))
        }
    }

    @Test
    fun `the fully specified algorithms ESP256, ESP384 and ESP512 are accepted, for the issuer and the device`() {
        val fullySpecified = mapOf(EcCurve.P256 to -9, EcCurve.P384 to -51, EcCurve.P521 to -52)
        for ((curve, algorithm) in fullySpecified) {
            val other = TestWallet(curve)
            val presented =
                other.deviceResponse(
                    BINDING,
                    NONCE,
                    issuerAlgorithm = algorithm.toDataItem(),
                    deviceCurve = curve,
                    deviceAlgorithm = algorithm.toDataItem(),
                )
            assertVerified(verify(presented, context(trusting(other))))
        }
    }

    @Test
    fun `the thumbprint of the encryption key is part of what the device signs`() {
        val encrypted = BINDING.copy(responseEncryptionKeyThumbprint = thumbprint("key-1"))
        val presented = wallet.deviceResponse(encrypted, NONCE)
        assertVerified(verify(presented, context(trusting(wallet), binding = encrypted)))
        val others = listOf(BINDING, BINDING.copy(responseEncryptionKeyThumbprint = thumbprint("key-2")))
        for (other in others) {
            assertRejected(
                verify(presented, context(trusting(wallet), binding = other)),
                RejectionReason.INVALID_KEY_BINDING,
                MdocPhrases.DEVICE_SIGNATURE,
            )
        }
    }

    private fun thumbprint(of: String): String =
        Base64URL.encode(MessageDigest.getInstance("SHA-256").digest(of.toByteArray())).toString()

    @Test
    fun `a response signed for another nonce, client id or response uri is refused`() {
        val others =
            listOf(
                wallet.deviceResponse(BINDING, "another nonce"),
                wallet.deviceResponse(BINDING.copy(clientId = "redirect_uri:https://other.example/r"), NONCE),
                wallet.deviceResponse(BINDING.copy(responseUri = "https://other.example/r"), NONCE),
            )
        for (other in others) {
            assertRefused(RejectionReason.INVALID_KEY_BINDING, MdocPhrases.DEVICE_SIGNATURE, other)
        }
    }

    @Test
    fun `a device signature with its payload embedded is refused`() {
        assertRefused(
            RejectionReason.INVALID_KEY_BINDING,
            MdocPhrases.DEVICE_SIGNATURE,
            wallet.deviceResponse(BINDING, NONCE, embedDevicePayload = true),
        )
    }

    @Test
    fun `a device signature whose payload is neither nil nor a byte string is refused`() {
        for (payload in listOf(Uint(9UL), Simple.UNDEFINED, IndefLengthBstr(listOf(byteArrayOf(1))))) {
            assertRefused(
                RejectionReason.MALFORMED,
                MdocPhrases.SIGNATURE_NOT_AS_ENCODED,
                response.withDeviceSignatureItem(PAYLOAD, payload),
            )
        }
    }

    @Test
    fun `a protected header other than the one its signature is checked over is refused, whoever signed it`() {
        // Multipaz checks the signature over the header as it would write it: `once`, for every one of these.
        val algorithm = Cose.COSE_LABEL_ALG.toDataItem()
        val es256 = Cbor.encode((-7).toDataItem())
        val es384 = Cbor.encode((-35).toDataItem())
        // -(2^64 - 1), which overflows to 1, the label of the algorithm, when it is read as a Long.
        val alias = Nint(ULong.MAX_VALUE)
        val once = encodedMap(algorithm to es256)
        val others =
            listOf(
                encodedMap(algorithm to es384, algorithm to es256),
                encodedMap(alias to es256),
                encodedMap(algorithm to es384, alias to es256),
                byteArrayOf(0xbf.toByte()) + once.drop(1) + 0xff.toByte(),
            )
        assertVerified(verify(response.withDeviceSignatureItem(PROTECTED, Bstr(once)), ctx()))
        assertVerified(verify(response.withIssuerAuthItem(PROTECTED, Bstr(once)), ctx()))
        for (other in others) {
            for (flawed in listOf(
                response.withDeviceSignatureItem(PROTECTED, Bstr(other)),
                response.withIssuerAuthItem(PROTECTED, Bstr(other)),
            )) {
                assertRefused(RejectionReason.MALFORMED, MdocPhrases.SIGNATURE_NOT_AS_ENCODED, flawed)
            }
        }
    }

    private fun CborMap.deviceSigned() =
        (items.getValue(Tstr("documents")) as CborArray).items.single()["deviceSigned"] as CborMap

    @Test
    fun `device signed elements other than the ones the signature is checked over are refused`() {
        // An empty map of indefinite length, where the device signed one of definite length.
        val indefinite = Tagged(Tagged.ENCODED_CBOR, Bstr(byteArrayOf(0xbf.toByte(), 0xff.toByte())))
        val flawed =
            response.withDocument { it.with("deviceSigned", response.deviceSigned().with("nameSpaces", indefinite)) }
        assertRefused(RejectionReason.MALFORMED, MdocPhrases.DEVICE_ELEMENTS_NOT_AS_ENCODED, flawed)
    }

    @Test
    fun `a document presented with the signature of another device is refused`() {
        // The same issuer, elements and request: only the device key is another one.
        val otherDevice = wallet.deviceResponse(BINDING, NONCE)
        assertVerified(verify(otherDevice, ctx()))
        val stolen = response.withDocument { it.with("deviceSigned", otherDevice.deviceSigned()) }
        assertRefused(RejectionReason.INVALID_KEY_BINDING, MdocPhrases.DEVICE_SIGNATURE, stolen)
    }

    @Test
    fun `the validity of the document includes both its ends and nothing outside them`() {
        val from = TestWallet.SIGNED_AT.toJavaInstant()
        val until = TestWallet.VALID_UNTIL.toJavaInstant()

        fun at(instant: Instant) = verify(response, context(trusting(wallet), at = instant))
        assertVerified(at(from))
        assertVerified(at(until))
        assertRejected(at(from.minusSeconds(1)), RejectionReason.NOT_YET_VALID, MdocPhrases.NOT_YET_VALID)
        assertRejected(at(until.plusSeconds(1)), RejectionReason.EXPIRED, MdocPhrases.EXPIRED)
    }

    @Test
    fun `without requested claims nothing is read and nobody is asked`() {
        assertNotAsked(MdocPhrases.NO_REQUEST, null)
    }

    @Test
    fun `a requested claim that is not a namespace and an element is the caller's mistake`() {
        val namespace = ClaimPathSegment.Key(DOC_TYPE)
        val element = ClaimPathSegment.Key(AGE)
        val paths =
            listOf(
                listOf(namespace),
                listOf(namespace, element, element),
                listOf(namespace, ClaimPathSegment.Index(0)),
                listOf(namespace, ClaimPathSegment.AllElements),
            )
        for (path in paths) {
            assertNotAsked(MdocPhrases.NOT_AN_ELEMENT, RequestedClaims(listOf(RequestedClaim(path))))
        }
    }

    private fun assertNotAsked(
        detail: String,
        requested: RequestedClaims?,
    ) {
        assertVerified(verify(response, ctx()))
        val trust = MdocFixtures.RecordingTrust()
        val engine = FakeEngine { error("the engine must not be called") }
        val result = verify(response, context(trust, requested = requested), MdocCredentialVerifier(engine))
        assertRejected(result, RejectionReason.INTERNAL_ERROR, detail)
        assertThat(trust.inputs).isEmpty()
        assertThat(engine.calls).isZero()
    }

    @Test
    fun `an interruption is thrown on, with the thread's flag set again`() {
        val verifier = MdocCredentialVerifier(FakeEngine { throw InterruptedException() })
        try {
            assertThatThrownBy { verify(response, ctx(), verifier) }.isInstanceOf(InterruptedException::class.java)
            assertThat(Thread.currentThread().isInterrupted).isTrue()
        } finally {
            Thread.interrupted()
        }
    }

    @Test
    fun `a cancellation is thrown on`() {
        val verifier = MdocCredentialVerifier(FakeEngine { throw CancellationException() })
        assertThatThrownBy { verify(response, ctx(), verifier) }.isInstanceOf(CancellationException::class.java)
    }

    @Test
    fun `on a thread already interrupted the outcome is the same and the flag stays`() {
        val late = context(trusting(wallet), at = NOW.plusSeconds(YEAR))
        try {
            Thread.currentThread().interrupt()
            assertVerified(verify(response, ctx()))
            assertThat(Thread.currentThread().isInterrupted).isTrue()
            assertRejected(verify(response, late), RejectionReason.EXPIRED, MdocPhrases.EXPIRED)
            assertThat(Thread.currentThread().isInterrupted).isTrue()
        } finally {
            Thread.interrupted()
        }
    }

    private class FakeEngine(
        private val onRead: () -> Nothing,
    ) : MdocEngine {
        var calls = 0

        override fun read(deviceResponse: ByteArray): UnverifiedDocument {
            calls++
            onRead()
        }
    }

    private companion object {
        const val PROTECTED = 0
        const val PAYLOAD = 2
        const val YEAR = 365L * 24 * 3600
    }
}
