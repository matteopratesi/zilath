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
import com.nimbusds.jose.util.Base64URL
import dev.zilath.verifier.core.MdocRequestBinding
import dev.zilath.verifier.core.RejectionReason
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import org.multipaz.cbor.Bstr
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.CborArray
import org.multipaz.cbor.CborMap
import org.multipaz.cbor.DataItem
import org.multipaz.cbor.IndefLengthBstr
import org.multipaz.cbor.IndefLengthTstr
import org.multipaz.cbor.Nint
import org.multipaz.cbor.Simple
import org.multipaz.cbor.Tagged
import org.multipaz.cbor.Tstr
import org.multipaz.cbor.Uint
import org.multipaz.cose.Cose
import org.multipaz.cose.CoseSign1
import org.multipaz.cose.toCoseLabel
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.EcPublicKey
import org.multipaz.crypto.EcPublicKeyDoubleCoordinate
import org.multipaz.crypto.X509Cert
import org.multipaz.mdoc.devicesigned.DeviceAuth
import org.multipaz.mdoc.issuersigned.IssuerSignedItem
import org.multipaz.mdoc.mso.MobileSecurityObject
import org.multipaz.mdoc.response.DeviceResponse
import org.multipaz.mdoc.response.MdocDocument
import java.math.BigInteger
import java.time.Instant
import kotlin.time.toKotlinInstant

/**
 * The [MdocEngine] of Multipaz 0.103.0, the one file of the module's main code that works with
 * Multipaz' mdoc types.
 *
 * Before anything is decoded, [checkCborShape] refuses a map key that is an array, a map or a
 * tag, nesting deeper than [MAX_CBOR_NESTING], the embedded CBOR included, and a COSE header
 * or key with more than [MAX_COSE_LABELS] labels.
 *
 * The CBOR decoder refuses bytes left over after the item. It
 * builds arrays and maps one item at a time, so a length the input declares allocates
 * nothing before the items are there. Of a map key that comes twice it keeps the last value,
 * a kind of decoder RFC 8949 §5.6 says suits only data that cannot be attacked: so the decoded
 * item is encoded again, and must give back the bytes received. That refuses a key sent twice
 * anywhere outside the byte strings that carry embedded CBOR, and also any encoding other than
 * the one Multipaz writes, such as an integer in a longer form than it needs, which RFC 8949
 * §4.1 does not forbid a wallet to send. Multipaz keeps a key of indefinite length apart from the
 * same text or bytes of definite length, and writes each back as it was, so no map may have a key
 * of indefinite length. The structure of the DeviceResponse is checked here,
 * on the decoded item, before Multipaz parses the document: Multipaz would parse every
 * kind of document the response carries, and accept a version other than "1.0".
 *
 * That says nothing of the inside of the byte strings, where there are two rules more. Multipaz
 * checks a signature over the protected header, and the device signature over the device signed
 * elements, as it would write them: they must be, byte for byte, what it writes. The Mobile Security
 * Object and every element handed over must encode again to the bytes they were read from, and no map
 * of theirs may have a key of indefinite length. An element that was not requested is held to
 * neither, and is never handed over.
 *
 * A member of the document that is not looked at here is ignored, the `errors` a wallet may report
 * there included: no signature covers it, and nothing of it is handed over.
 *
 * Multipaz validates the issuer's whole certificate chain before the signature, without a trust
 * anchor. It is stricter there than [X509TrustEvaluator]: it refuses a certificate with a critical
 * extension other than key usage, basic constraints, extended key usage and subject alternative
 * name, so a CA with name constraints marked critical, as RFC 5280 has them, can be an anchor but
 * cannot be sent in the chain; and it validates the certificates above the anchor too.
 *
 * Multipaz logs through its own `Logger`, which on the JVM prints to standard output unless
 * the application sets `Logger.logPrinter`. Parsing a document whose MSO has a malformed
 * `status` logs a warning, before any signature is checked; with the `MULTIPAZ_DEBUG`
 * environment variable set, the malformed item itself is logged as well.
 */
internal class MultipazMdocEngine : MdocEngine {
    override fun read(deviceResponse: ByteArray): UnverifiedDocument {
        checkCborShape(deviceResponse)
        val root =
            try {
                Cbor.decode(deviceResponse)
            } catch (ignored: IllegalArgumentException) {
                reject(RejectionReason.MALFORMED, MdocPhrases.NOT_CBOR)
            }
        if (!Cbor.encode(root).contentEquals(deviceResponse) || hasIndefiniteLengthKey(root)) {
            reject(RejectionReason.MALFORMED, MdocPhrases.NOT_AS_ENCODED)
        }
        val documentItem = singleDocumentOf(root)
        val document = runBlocking { MdocDocument.fromDataItem(documentItem) }
        checkSignatureEncoding(documentItem["issuerSigned"]["issuerAuth"])
        documentItem.getOrNull("deviceSigned")?.let { checkDeviceSignedEncoding(it, document) }
        val mso = mobileSecurityObjectOf(document.issuerAuth)
        val chain = certificateChainOf(document)
        return MultipazDocument(
            document = document,
            hasStatus = mso.hasKey("status"),
            issuerCertificateChain = chain.map { it.encoded.toByteArray() },
            issuerKeyCurve = chain.firstOrNull()?.let(::curveOf),
            issuerAlgorithm = algorithmOf(document.issuerAuth),
            deviceAuthentication = deviceAuthenticationOf(documentItem, document, mso),
        )
    }

    /**
     * The one document of [root], once [root] is a map with `version` "1.0", `status` 0, exactly
     * one document in `documents`, and no other member. `documentErrors` and the members of later
     * versions that Multipaz reads (`zkDocuments`, `encryptedDocuments`, `otherDocuments`) are
     * unsupported rather than malformed.
     */
    private fun singleDocumentOf(root: DataItem): DataItem {
        if (root !is CborMap) reject(RejectionReason.MALFORMED, MdocPhrases.NOT_A_DEVICE_RESPONSE)
        val members =
            root.items.keys.map { key ->
                (key as? Tstr)?.value ?: reject(RejectionReason.MALFORMED, MdocPhrases.UNKNOWN_MEMBER)
            }
        if (members.any { it in UNSUPPORTED_MEMBERS }) {
            reject(RejectionReason.UNSUPPORTED_FORMAT, MdocPhrases.NOT_ONE_PLAIN_DOCUMENT)
        }
        if (members.any { it !in KNOWN_MEMBERS }) reject(RejectionReason.MALFORMED, MdocPhrases.UNKNOWN_MEMBER)
        val version = (root.getOrNull("version") as? Tstr)?.value
        if (version == null) reject(RejectionReason.MALFORMED, MdocPhrases.NOT_A_DEVICE_RESPONSE)
        if (version != SUPPORTED_VERSION) reject(RejectionReason.UNSUPPORTED_FORMAT, MdocPhrases.UNSUPPORTED_VERSION)
        val status = root.getOrNull("status")
        if (status !is Uint) reject(RejectionReason.MALFORMED, MdocPhrases.NOT_A_DEVICE_RESPONSE)
        if (status.value != 0UL) reject(RejectionReason.MALFORMED, MdocPhrases.ERROR_STATUS)
        val documents = (root.getOrNull("documents") as? CborArray)?.items
        if (documents.isNullOrEmpty()) reject(RejectionReason.MALFORMED, MdocPhrases.NO_DOCUMENT)
        if (documents.size > 1) reject(RejectionReason.UNSUPPORTED_FORMAT, MdocPhrases.NOT_ONE_PLAIN_DOCUMENT)
        return documents.single()
    }

    /**
     * Refuses a COSE_Sign1 that Multipaz reads more loosely than RFC 9052 §4.2 defines it. It takes
     * any payload that is not a byte string for an absent one, where only nil says so. And it checks
     * the signature over the protected header as it would write it, not as it was sent, so a header
     * nobody signed could stand in the place of the one signed: with a label twice, with one that
     * overflows to another, or in a map of indefinite length.
     */
    private fun checkSignatureEncoding(coseSign1: DataItem) {
        val payload = coseSign1[2]
        val headerSigned = CoseSign1.fromDataItem(coseSign1).toDataItem()[0].asBstr
        val asSigned = (payload is Bstr || payload == Simple.NULL) && coseSign1[0].asBstr.contentEquals(headerSigned)
        if (!asSigned) reject(RejectionReason.MALFORMED, MdocPhrases.SIGNATURE_NOT_AS_ENCODED)
    }

    /** The same for [deviceSigned]: its signature, if it has one, and the elements that signature is checked over. */
    private fun checkDeviceSignedEncoding(
        deviceSigned: DataItem,
        document: MdocDocument,
    ) {
        deviceSigned["deviceAuth"].getOrNull("deviceSignature")?.let(::checkSignatureEncoding)
        val elementsSigned = Cbor.encode(document.deviceNamespaces.toDataItem())
        if (!deviceSigned["nameSpaces"].asTagged.asBstr.contentEquals(elementsSigned)) {
            reject(RejectionReason.MALFORMED, MdocPhrases.DEVICE_ELEMENTS_NOT_AS_ENCODED)
        }
    }

    /**
     * The Mobile Security Object [issuerAuth] signs, as the map it is in CBOR, once it encodes again
     * to the bytes signed, which a key present twice does not, the names of its members are plain
     * text strings, and no map in it has a key of indefinite length, since a `status` with such a name
     * would be there and not be found. It is embedded CBOR by its tag, which Multipaz does not look at, and its
     * version is "1.0": Multipaz only warns about one it does not know.
     */
    private fun mobileSecurityObjectOf(issuerAuth: CoseSign1): CborMap {
        val payload = issuerAuth.payload ?: reject(RejectionReason.MALFORMED, MdocPhrases.DOES_NOT_DECODE)
        val embedded = Cbor.decode(payload)
        val mso = embedded.asTaggedEncodedCbor
        val signed = embedded.asTagged.asBstr
        val oneReading =
            Cbor.encode(embedded).contentEquals(payload) &&
                Cbor.encode(mso).contentEquals(signed) &&
                mso is CborMap &&
                mso.items.keys.all { it is Tstr } &&
                !hasIndefiniteLengthKey(mso)
        if (!oneReading) reject(RejectionReason.MALFORMED, MdocPhrases.MSO_NOT_AS_ENCODED)
        if ((mso.getOrNull("version") as? Tstr)?.value != SUPPORTED_VERSION) {
            reject(RejectionReason.UNSUPPORTED_FORMAT, MdocPhrases.UNSUPPORTED_MSO_VERSION)
        }
        return mso
    }

    /**
     * The certificates of `x5chain`, the very ones Multipaz verifies the signature with. In the
     * protected and the unprotected header at once it is refused, since the two could differ: RFC
     * 9052 §3 has applications verify that a label does not occur in both.
     */
    private fun certificateChainOf(document: MdocDocument): List<X509Cert> {
        val label = Cose.COSE_LABEL_X5CHAIN.toCoseLabel
        val inProtected = label in document.issuerAuth.protectedHeaders
        val inUnprotected = label in document.issuerAuth.unprotectedHeaders
        if (inProtected && inUnprotected) reject(RejectionReason.MALFORMED, MdocPhrases.CHAIN_TWICE)
        return if (inProtected || inUnprotected) document.issuerCertChain.certificates else emptyList()
    }

    /**
     * The curve of [signer]'s key as Multipaz reads it, with the X.509 parser that later gives the
     * key the issuer signature is checked with: a certificate that parser refuses, such as one
     * followed by stray bytes, is refused here as well.
     */
    private fun curveOf(signer: X509Cert): Curve? {
        val key =
            try {
                signer.publicKey
            } catch (ignored: Exception) {
                reject(RejectionReason.MALFORMED, MdocPhrases.ISSUER_CERTIFICATE_DOES_NOT_DECODE)
            }
        return (key as? EcPublicKey)?.curve?.let(CURVES::get)
    }

    /**
     * The COSE `alg` of the protected header, where Multipaz reads it, and only as a negative
     * integer: Multipaz reads a header value as a `Long` and narrows it to an `Int`, so a positive
     * value past 2^63, or a wider negative one, would reach the signature check as some other
     * algorithm.
     */
    private fun algorithmOf(signature: CoseSign1): Int? {
        val alg = signature.protectedHeaders[Cose.COSE_LABEL_ALG.toCoseLabel] as? Nint ?: return null
        return if (alg.value <= Int.MAX_VALUE.toULong()) -alg.value.toInt() else null
    }

    /**
     * Read from [documentItem] as well as from the parsed [document]: Multipaz takes the
     * `deviceSignature` of a `deviceAuth` that carries a `deviceMac` too, and such a `deviceAuth`
     * is refused here as a MAC. The device key is read from [mso], already decoded: asking
     * [document] for it would decode the Mobile Security Object a second time.
     */
    private fun deviceAuthenticationOf(
        documentItem: DataItem,
        document: MdocDocument,
        mso: CborMap,
    ): DeviceAuthentication {
        val deviceAuth = documentItem.getOrNull("deviceSigned")?.getOrNull("deviceAuth")
        if (deviceAuth != null && deviceAuth.hasKey("deviceMac")) return DeviceAuthentication.Mac
        return when (val auth = document.deviceAuth) {
            null -> DeviceAuthentication.Absent
            is DeviceAuth.Mac -> DeviceAuthentication.Mac
            is DeviceAuth.Signature ->
                DeviceAuthentication.Signature(
                    algorithm = algorithmOf(auth.signature),
                    deviceKeyCurve =
                        (MobileSecurityObject.fromDataItem(mso).deviceKey as? EcPublicKey)?.curve?.let(CURVES::get),
                )
        }
    }

    private companion object {
        const val SUPPORTED_VERSION = "1.0"
        val KNOWN_MEMBERS = setOf("version", "documents", "status")
        val UNSUPPORTED_MEMBERS = setOf("documentErrors", "zkDocuments", "encryptedDocuments", "otherDocuments")
    }
}

/**
 * Whether a map of [item], itself included, has a text or byte string of indefinite length as a key.
 * It does not look inside byte strings. The recursion is bounded by the nesting [checkCborShape]
 * accepts.
 */
private fun hasIndefiniteLengthKey(item: DataItem): Boolean =
    when (item) {
        is CborMap ->
            item.items.any { (key, value) ->
                key is IndefLengthTstr || key is IndefLengthBstr || hasIndefiniteLengthKey(value)
            }
        is CborArray -> item.items.any(::hasIndefiniteLengthKey)
        is Tagged -> hasIndefiniteLengthKey(item.taggedItem)
        else -> false
    }

private val CURVES = mapOf(EcCurve.P256 to Curve.P_256, EcCurve.P384 to Curve.P_384, EcCurve.P521 to Curve.P_521)

private class MultipazDocument(
    private val document: MdocDocument,
    private val hasStatus: Boolean,
    override val issuerCertificateChain: List<ByteArray>,
    override val issuerKeyCurve: Curve?,
    override val issuerAlgorithm: Int?,
    override val deviceAuthentication: DeviceAuthentication,
) : UnverifiedDocument {
    override val docType: String get() = document.docType

    /**
     * Multipaz verifies documents through a response, so [document] goes into one of its own, as
     * the object it is: what was read is what is verified. The transcript that counts is the one
     * given to the verification; the builder keeps its own for signing. It is built out here, where
     * an exception is not taken for a defect of the response.
     */
    override fun verify(
        binding: MdocRequestBinding,
        nonce: String,
        at: Instant,
    ): VerifiedDocument {
        val thumbprint = binding.responseEncryptionKeyThumbprint?.let { Base64URL(it).decode() }
        val transcript = sessionTranscript(binding.clientId, nonce, thumbprint, binding.responseUri)
        val response = DeviceResponse.Builder(transcript, DeviceResponse.STATUS_OK).addDocument(document).build()
        rejectingDefects(MdocPhrases.DOES_NOT_VERIFY) {
            try {
                runBlocking {
                    response.verifySingleDoc(
                        sessionTranscript = transcript,
                        transactionData = emptyList(),
                        atTime = at.toKotlinInstant(),
                        keyBindingRequired = true,
                    )
                }
            } catch (failure: IllegalStateException) {
                throw rejectionOf(failure) ?: failure
            }
        }
        return MultipazVerifiedDocument(document, hasStatus)
    }

    /**
     * The rejection for a [failure] of Multipaz' verification, which has no typed errors: it is told
     * by how its message begins. Whatever the sender chose, a namespace or the name of an element,
     * comes after the words looked for here. Null for any other message.
     */
    private fun rejectionOf(failure: IllegalStateException): MdocRejection? {
        val message = failure.message.orEmpty()
        val known = FAILURES.firstOrNull { message.startsWith(it.beginning) } ?: return null
        return MdocRejection(known.reason, known.detail)
    }

    private class Failure(
        val beginning: String,
        val reason: RejectionReason,
        val detail: String,
    )

    private companion object {
        fun failures(
            reason: RejectionReason,
            detail: String,
            vararg beginnings: String,
        ): List<Failure> = beginnings.map { Failure(it, reason, detail) }

        val FAILURES: List<Failure> =
            failures(
                RejectionReason.INVALID_ISSUER_SIGNATURE,
                MdocPhrases.ISSUER_SIGNATURE,
                "Signature on MSO failed to verify",
                "IssuerAuth signature structure or headers are invalid",
            ) +
                failures(
                    RejectionReason.INVALID_ISSUER_SIGNATURE,
                    MdocPhrases.ISSUER_CERTIFICATE,
                    "Issuer certificate chain validation failed",
                    "DS certificate does not have digitalSignature key usage",
                    "COSE x5t cannot appear",
                    "Invalid x5t header",
                ) +
                failures(
                    RejectionReason.INVALID_ISSUER_SIGNATURE,
                    MdocPhrases.SIGNED_OUTSIDE_CERTIFICATE,
                    "MSO signed date is outside DS certificate validity period",
                ) +
                failures(RejectionReason.NOT_YET_VALID, MdocPhrases.NOT_YET_VALID, "MSO is not yet valid") +
                failures(RejectionReason.EXPIRED, MdocPhrases.EXPIRED, "MSO is not valid anymore") +
                failures(
                    RejectionReason.INVALID_KEY_BINDING,
                    MdocPhrases.DEVICE_SIGNATURE,
                    "Device authentication signature",
                    "Keyless mdoc",
                    "Key-bound mdoc",
                ) +
                failures(
                    RejectionReason.DISCLOSURE_TAMPERED,
                    MdocPhrases.TAMPERED,
                    "Digest mismatch",
                    "No digests ID",
                    "IssuerSignedItem random",
                    "IssuerSignedItem digestID",
                ) +
                failures(RejectionReason.MALFORMED, MdocPhrases.INVALID_MSO, "Invalid MSO")
    }
}

private class MultipazVerifiedDocument(
    private val document: MdocDocument,
    override val hasStatus: Boolean,
) : VerifiedDocument {
    private val signer = document.issuerCertChain.certificates.first()

    override val docType: String get() = document.docType

    override val signerCertificate: ByteArray get() = signer.encoded.toByteArray()

    override val signerKey: SignerKey
        get() {
            val key = signer.publicKey as EcPublicKeyDoubleCoordinate
            return SignerKey(CURVES.getValue(key.curve), BigInteger(1, key.x), BigInteger(1, key.y))
        }

    override fun issuerSignedElements(wanted: Set<ElementName>): JsonObject =
        rejectingDefects(MdocPhrases.DOES_NOT_VERIFY) {
            val namespaces = mutableMapOf<String, MutableMap<String, JsonElement>>()
            for ((namespace, element) in wanted) {
                val item = document.issuerNamespaces.data[namespace]?.get(element) ?: continue
                namespaces.getOrPut(namespace) { mutableMapOf() }[element] = signedValueOf(namespace, item)
            }
            JsonObject(namespaces.mapValues { (_, elements) -> JsonObject(elements) })
        }

    /**
     * The value of [item], once the item it is read from encodes again to what the issuer signed.
     * Multipaz compared the digest of the bytes received, which a member present twice, or text
     * that is not UTF-8, leaves right while the value read is only one of the readings. A key of
     * indefinite length leaves it right too, and is a second reading of the key of definite length.
     */
    private fun signedValueOf(
        namespace: String,
        item: IssuerSignedItem,
    ): JsonElement {
        val digest = runBlocking { item.calculateDigest(document.mso.digestAlgorithm) }
        val asSigned = document.mso.valueDigests[namespace]?.get(item.digestId) == digest
        if (!asSigned || hasIndefiniteLengthKey(item.dataItem)) {
            reject(RejectionReason.MALFORMED, MdocPhrases.ELEMENT_NOT_AS_SIGNED)
        }
        return jsonOf(item.dataElementValue)
            ?: reject(RejectionReason.UNSUPPORTED_FORMAT, MdocPhrases.ELEMENT_NOT_SUPPORTED)
    }

    /**
     * [value] in JSON: a boolean, an integer that fits a `Long`, a text string, or a `tdate` or
     * `full-date` as the text it is. Null for anything else. The integers are read from the
     * unsigned value CBOR carries: [Nint.value] is the absolute value, and 0 stands for -2^64, which
     * does not fit it.
     */
    private fun jsonOf(value: DataItem): JsonPrimitive? =
        when (value) {
            Simple.TRUE -> JsonPrimitive(true)
            Simple.FALSE -> JsonPrimitive(false)
            is Uint -> if (value.value < TWO_TO_THE_63) JsonPrimitive(value.value.toLong()) else null
            is Nint -> if (value.value in 1UL..TWO_TO_THE_63) JsonPrimitive(-value.value.toLong()) else null
            is Tstr -> JsonPrimitive(value.value)
            is Tagged -> dateOf(value)
            else -> null
        }

    /** The text of a `full-date` or a `tdate`, once it reads as one; null for any other tag. */
    private fun dateOf(value: Tagged): JsonPrimitive? =
        try {
            when (value.tagNumber) {
                Tagged.FULL_DATE_STRING -> value.asDateString
                Tagged.DATE_TIME_STRING -> value.asDateTimeString
                else -> null
            }?.let { JsonPrimitive(value.taggedItem.asTstr) }
        } catch (ignored: IllegalArgumentException) {
            null
        }

    private companion object {
        const val TWO_TO_THE_63 = 0x8000_0000_0000_0000UL
    }
}
