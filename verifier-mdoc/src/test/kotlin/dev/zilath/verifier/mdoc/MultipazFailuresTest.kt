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

import dev.zilath.verifier.core.RejectionReason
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
import org.assertj.core.api.Assertions.catchThrowable
import org.junit.jupiter.api.Test
import org.multipaz.cbor.Bstr
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.CborArray
import org.multipaz.cbor.CborMap
import org.multipaz.cbor.DataItem
import org.multipaz.cbor.Simple
import org.multipaz.cbor.Tstr
import org.multipaz.cbor.Uint
import org.multipaz.cbor.toDataItem
import org.multipaz.cose.Cose
import org.multipaz.cose.CoseLabel
import org.multipaz.cose.toCoseLabel
import org.multipaz.crypto.X509Cert
import org.multipaz.crypto.X509CertChain
import org.multipaz.crypto.X509KeyUsage
import java.security.MessageDigest
import kotlin.time.Duration.Companion.days
import kotlin.time.toJavaInstant

/**
 * Multipaz has no typed errors, so each message the engine looks for is brought about here: a new
 * version of the library that words one differently fails one of these tests.
 */
class MultipazFailuresTest {
    private val wallet = TestWallet()
    private val response = wallet.deviceResponse(BINDING, NONCE)

    private fun assertRefused(
        reason: RejectionReason,
        detail: String,
        flawed: CborMap,
        sound: CborMap = response,
    ) {
        assertVerified(verify(sound, context(trusting(wallet))))
        assertRejected(verify(flawed, context(trusting(wallet))), reason, detail)
    }

    private fun assertIssuerSignature(flawed: CborMap) =
        assertRefused(RejectionReason.INVALID_ISSUER_SIGNATURE, MdocPhrases.ISSUER_SIGNATURE, flawed)

    private fun assertIssuerCertificate(
        flawed: CborMap,
        sound: CborMap = response,
    ) = assertRefused(RejectionReason.INVALID_ISSUER_SIGNATURE, MdocPhrases.ISSUER_CERTIFICATE, flawed, sound)

    private fun assertTampered(flawed: CborMap) =
        assertRefused(RejectionReason.DISCLOSURE_TAMPERED, MdocPhrases.TAMPERED, flawed)

    private val critical: Map<CoseLabel, DataItem> =
        mapOf(Cose.COSE_LABEL_CRIT.toCoseLabel to CborArray(mutableListOf(Uint(99UL)), false))

    @Test
    fun `Signature on MSO failed to verify`() {
        assertIssuerSignature(response.withIssuerSignatureChanged())
    }

    private fun CborMap.withIssuerSignatureChanged(): CborMap =
        withDocument { document ->
            val issuerSigned = document.items.getValue(Tstr("issuerSigned")) as CborMap
            val issuerAuth = issuerSigned.items.getValue(Tstr("issuerAuth")) as CborArray
            val signature = (issuerAuth.items[3] as Bstr).value.copyOf()
            signature[signature.lastIndex] = (signature.last().toInt() xor 1).toByte()
            val changed = CborArray(issuerAuth.items.toMutableList().also { it[3] = Bstr(signature) }, false)
            document.with("issuerSigned", issuerSigned.with("issuerAuth", changed))
        }

    @Test
    fun `IssuerAuth signature structure or headers are invalid`() {
        // A critical header must be protected, and must be one that is understood.
        assertIssuerSignature(wallet.deviceResponse(BINDING, NONCE, issuerUnprotectedHeaders = critical))
        assertIssuerSignature(wallet.deviceResponse(BINDING, NONCE, issuerProtectedHeaders = critical))
    }

    @Test
    fun `Issuer certificate chain validation failed`() {
        val unrelated = X509CertChain(listOf(wallet.issuerCertificate, TestWallet().issuerCertificate))
        assertIssuerCertificate(wallet.deviceResponse(BINDING, NONCE, x5chainValue = unrelated.toDataItem()))
    }

    private fun withCertificate(certificate: X509Cert) =
        wallet.deviceResponse(BINDING, NONCE, x5chainValue = X509CertChain(listOf(certificate)).toDataItem())

    @Test
    fun `DS certificate does not have digitalSignature key usage`() {
        assertIssuerCertificate(withCertificate(wallet.certificate(keyUsage = setOf(X509KeyUsage.KEY_CERT_SIGN))))
    }

    @Test
    fun `MSO signed date is outside DS certificate validity period`() {
        assertRefused(
            RejectionReason.INVALID_ISSUER_SIGNATURE,
            MdocPhrases.SIGNED_OUTSIDE_CERTIFICATE,
            withCertificate(wallet.certificate(validFrom = TestWallet.SIGNED_AT + 1.days)),
        )
        val fromTheSameInstant = withCertificate(wallet.certificate(validFrom = TestWallet.SIGNED_AT))
        assertVerified(verify(fromTheSameInstant, context(trusting(wallet))))
    }

    private fun x5t(of: ByteArray): Map<CoseLabel, DataItem> {
        val hash = MessageDigest.getInstance("SHA-256").digest(of)
        val value = CborArray(mutableListOf((-16).toDataItem(), Bstr(hash)), false)
        return mapOf(Cose.COSE_LABEL_X5T.toCoseLabel to value)
    }

    private val rightX5t get() = x5t(wallet.issuerCertificate.encoded.toByteArray())

    private val withX5t get() = wallet.deviceResponse(BINDING, NONCE, issuerUnprotectedHeaders = rightX5t)

    @Test
    fun `COSE x5t cannot appear in both headers`() {
        val twice =
            wallet.deviceResponse(
                BINDING,
                NONCE,
                issuerProtectedHeaders = rightX5t,
                issuerUnprotectedHeaders = rightX5t,
            )
        assertIssuerCertificate(twice, withX5t)
    }

    @Test
    fun `Invalid x5t header`() {
        val other = x5t(TestWallet().issuerCertificate.encoded.toByteArray())
        assertIssuerCertificate(wallet.deviceResponse(BINDING, NONCE, issuerUnprotectedHeaders = other), withX5t)
    }

    private fun assertAtTime(
        at: kotlin.time.Instant,
        reason: RejectionReason,
        detail: String,
    ) {
        assertVerified(verify(response, context(trusting(wallet))))
        assertRejected(verify(response, context(trusting(wallet), at = at.toJavaInstant())), reason, detail)
    }

    @Test
    fun `MSO is not yet valid`() {
        assertAtTime(TestWallet.SIGNED_AT - 1.days, RejectionReason.NOT_YET_VALID, MdocPhrases.NOT_YET_VALID)
    }

    @Test
    fun `MSO is not valid anymore`() {
        assertAtTime(TestWallet.VALID_UNTIL + 1.days, RejectionReason.EXPIRED, MdocPhrases.EXPIRED)
    }

    @Test
    fun `Device authentication signature`() {
        assertRefused(
            RejectionReason.INVALID_KEY_BINDING,
            MdocPhrases.DEVICE_SIGNATURE,
            wallet.deviceResponse(BINDING, "another nonce"),
        )
    }

    /** The verifier stops these before trust, so the engine is asked directly. */
    private fun assertEngineRefuses(flawed: CborMap) {
        engineVerify(response)
        val thrown = catchThrowable { engineVerify(flawed) }
        assertThat(thrown).isInstanceOf(MdocRejection::class.java)
        val rejection = thrown as MdocRejection
        assertThat(rejection.reason).isEqualTo(RejectionReason.INVALID_KEY_BINDING)
        assertThat(rejection.detail).isEqualTo(MdocPhrases.DEVICE_SIGNATURE)
    }

    private fun engineVerify(presented: CborMap) =
        MultipazMdocEngine().read(Cbor.encode(presented)).verify(BINDING, NONCE, NOW)

    @Test
    fun `Keyless mdoc`() {
        assertEngineRefuses(wallet.deviceResponse(BINDING, NONCE, msoDeviceKey = false))
        assertEngineRefuses(
            wallet.deviceResponse(BINDING, NONCE, msoDeviceKey = false, deviceAuth = DeviceAuthKind.NONE),
        )
    }

    @Test
    fun `Key-bound mdoc`() {
        assertEngineRefuses(wallet.deviceResponse(BINDING, NONCE, deviceAuth = DeviceAuthKind.NONE))
    }

    private val signedItems = issuerItems(mapOf(DOC_TYPE to mapOf(AGE to Simple.TRUE)))

    private fun sending(sent: Map<String, List<ByteArray>>) =
        wallet.deviceResponse(BINDING, NONCE, items = signedItems, sentItems = sent)

    @Test
    fun `Digest mismatch`() {
        assertTampered(sending(mapOf(DOC_TYPE to listOf(issuerItem(0, AGE, Simple.FALSE)))))
    }

    @Test
    fun `an element named like another failure is still a digest mismatch`() {
        val name = "MSO is not yet valid"
        val signed = issuerItems(mapOf(DOC_TYPE to mapOf(AGE to Simple.TRUE, name to Simple.TRUE)))
        val sent = mapOf(DOC_TYPE to listOf(issuerItem(0, AGE, Simple.TRUE), issuerItem(1, name, Simple.FALSE)))
        val sound = wallet.deviceResponse(BINDING, NONCE, items = signed)
        val changed = wallet.deviceResponse(BINDING, NONCE, items = signed, sentItems = sent)
        assertRefused(RejectionReason.DISCLOSURE_TAMPERED, MdocPhrases.TAMPERED, changed, sound)
    }

    @Test
    fun `No digests ID, for a namespace or for an element`() {
        val item = signedItems.getValue(DOC_TYPE)
        assertTampered(sending(signedItems + ("unsigned.namespace" to item)))
        assertTampered(sending(mapOf(DOC_TYPE to item + issuerItem(99, "added", Simple.TRUE))))
    }

    @Test
    fun `IssuerSignedItem random`() {
        val short = mapOf(DOC_TYPE to listOf(issuerItem(0, AGE, Simple.TRUE, random = ByteArray(15))))
        assertTampered(wallet.deviceResponse(BINDING, NONCE, items = short))
    }

    @Test
    fun `IssuerSignedItem digestID`() {
        assertTampered(sending(mapOf(DOC_TYPE to listOf(issuerItem(1L shl 31, AGE, Simple.TRUE)))))
    }

    @Test
    fun `Invalid MSO`() {
        assertRefused(
            RejectionReason.MALFORMED,
            MdocPhrases.INVALID_MSO,
            wallet.deviceResponse(BINDING, NONCE, validUntil = TestWallet.SIGNED_AT),
        )
    }

    @Test
    fun `any other message of the library is a document that does not verify`() {
        assertRefused(
            RejectionReason.MALFORMED,
            MdocPhrases.DOES_NOT_VERIFY,
            wallet.deviceResponse(BINDING, NONCE, msoDocType = "eu.europa.ec.other.1"),
        )
    }
}
