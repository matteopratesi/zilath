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
import dev.zilath.verifier.core.RejectionReason
import kotlinx.coroutines.runBlocking
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.CborArray
import org.multipaz.cbor.CborMap
import org.multipaz.cbor.DataItem
import org.multipaz.cbor.Nint
import org.multipaz.cbor.Tstr
import org.multipaz.cbor.Uint
import org.multipaz.cose.Cose
import org.multipaz.cose.CoseSign1
import org.multipaz.cose.toCoseLabel
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.EcPublicKey
import org.multipaz.crypto.X509Cert
import org.multipaz.mdoc.devicesigned.DeviceAuth
import org.multipaz.mdoc.response.MdocDocument

/**
 * The [MdocEngine] of Multipaz 0.103.0, the one file of the module's main code that works with
 * Multipaz' mdoc types.
 *
 * The CBOR decoder refuses nesting deeper than 100 and bytes left over after the item. It
 * builds arrays and maps one item at a time, so a length the input declares allocates
 * nothing before the items are there. Of a map key that comes twice it keeps the last value,
 * a kind of decoder RFC 8949 §5.6 says suits only data that cannot be attacked: so the decoded
 * item is encoded again, and must give back the bytes received. That refuses a key sent twice
 * anywhere outside the byte strings that carry embedded CBOR, and also any encoding other than
 * the one Multipaz writes, such as an integer in a longer form than it needs, which RFC 8949
 * §4.1 does not forbid a wallet to send. The structure of the DeviceResponse is checked here,
 * on the decoded item, before Multipaz parses the document: Multipaz would parse every
 * kind of document the response carries, and accept a version other than "1.0".
 *
 * Multipaz logs through its own `Logger`, which on the JVM prints to standard output unless
 * the application sets `Logger.logPrinter`. Parsing a document whose MSO has a malformed
 * `status` logs a warning, before any signature is checked; with the `MULTIPAZ_DEBUG`
 * environment variable set, the malformed item itself is logged as well.
 */
internal class MultipazMdocEngine : MdocEngine {
    override fun read(deviceResponse: ByteArray): UnverifiedDocument {
        val root =
            try {
                Cbor.decode(deviceResponse)
            } catch (ignored: IllegalArgumentException) {
                reject(RejectionReason.MALFORMED, MdocPhrases.NOT_CBOR)
            }
        if (!Cbor.encode(root).contentEquals(deviceResponse)) {
            reject(RejectionReason.MALFORMED, MdocPhrases.NOT_AS_ENCODED)
        }
        val documentItem = singleDocumentOf(root)
        val document = runBlocking { MdocDocument.fromDataItem(documentItem) }
        val chain = certificateChainOf(document.issuerAuth)
        return MultipazDocument(
            docType = document.docType,
            issuerCertificateChain = chain.map { it.encoded.toByteArray() },
            issuerKeyCurve = chain.firstOrNull()?.let(::curveOf),
            issuerAlgorithm = algorithmOf(document.issuerAuth),
            deviceAuthentication = deviceAuthenticationOf(documentItem, document),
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
     * `x5chain` of [issuerAuth], read where Multipaz reads it when it verifies the signature: the
     * protected header first, then the unprotected one. In both at once it is refused, since the
     * two could differ: RFC 9052 §3 has applications verify that a label does not occur in both.
     */
    private fun certificateChainOf(issuerAuth: CoseSign1): List<X509Cert> {
        val label = Cose.COSE_LABEL_X5CHAIN.toCoseLabel
        val protected = issuerAuth.protectedHeaders[label]
        val unprotected = issuerAuth.unprotectedHeaders[label]
        if (protected != null && unprotected != null) reject(RejectionReason.MALFORMED, MdocPhrases.CHAIN_TWICE)
        val chain = protected ?: unprotected ?: return emptyList()
        return chain.asX509CertChain.certificates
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
     * is refused here as a MAC.
     */
    private fun deviceAuthenticationOf(
        documentItem: DataItem,
        document: MdocDocument,
    ): DeviceAuthentication {
        val deviceAuth = documentItem.getOrNull("deviceSigned")?.getOrNull("deviceAuth")
        if (deviceAuth != null && deviceAuth.hasKey("deviceMac")) return DeviceAuthentication.Mac
        return when (val auth = document.deviceAuth) {
            null -> DeviceAuthentication.Absent
            is DeviceAuth.Mac -> DeviceAuthentication.Mac
            is DeviceAuth.Signature ->
                DeviceAuthentication.Signature(
                    algorithm = algorithmOf(auth.signature),
                    deviceKeyCurve = (document.mso.deviceKey as? EcPublicKey)?.curve?.let(CURVES::get),
                )
        }
    }

    private class MultipazDocument(
        override val docType: String,
        override val issuerCertificateChain: List<ByteArray>,
        override val issuerKeyCurve: Curve?,
        override val issuerAlgorithm: Int?,
        override val deviceAuthentication: DeviceAuthentication,
    ) : UnverifiedDocument

    private companion object {
        const val SUPPORTED_VERSION = "1.0"
        val KNOWN_MEMBERS = setOf("version", "documents", "status")
        val UNSUPPORTED_MEMBERS = setOf("documentErrors", "zkDocuments", "encryptedDocuments", "otherDocuments")
        val CURVES = mapOf(EcCurve.P256 to Curve.P_256, EcCurve.P384 to Curve.P_384, EcCurve.P521 to Curve.P_521)
    }
}
