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
import dev.zilath.verifier.core.MdocRequestBinding
import dev.zilath.verifier.core.RejectionReason
import kotlinx.serialization.json.JsonObject
import java.math.BigInteger
import java.time.Instant
import java.util.concurrent.CancellationException

/**
 * The part of mdoc verification that belongs to an ISO/IEC 18013-5 library: decoding a
 * DeviceResponse and checking its signatures. It sits behind this interface so that the
 * library's types never reach a public signature, and the library can be replaced without
 * touching the API. [MultipazMdocEngine] is the one implementation.
 *
 * An engine never decides trust and never chooses what the application receives: both belong
 * to [MdocCredentialVerifier].
 */
internal interface MdocEngine {
    /**
     * Decodes [deviceResponse] and checks its structure, without checking any signature: CBOR
     * with no map key sent twice or that is an array, a map or a tag, nested no deeper than
     * [MAX_CBOR_NESTING], with no more than [MAX_COSE_LABELS] labels in a COSE header or key; a
     * DeviceResponse version "1.0" with status 0 and exactly one document, and nothing else; in
     * the document, signatures and device signed elements encoded as the engine checks them, and
     * a Mobile Security Object version "1.0" that encodes again to the bytes the issuer signed.
     *
     * @throws MdocRejection for each defect of the input it looks for. Any other exception is a
     *   defect it did not look for, which the verifier reports as a DeviceResponse that does not
     *   decode.
     */
    fun read(deviceResponse: ByteArray): UnverifiedDocument
}

/**
 * What [MdocEngine.read] found in the one document of a DeviceResponse. Nothing in it has been
 * verified: every value was written by whoever sent the response.
 */
internal interface UnverifiedDocument {
    /** The `docType` of the document. */
    val docType: String

    /**
     * The `x5chain` of `issuerAuth`, signer first, each certificate as DER. Empty when the
     * header is missing.
     */
    val issuerCertificateChain: List<ByteArray>

    /**
     * The curve of the signer's key, as the engine reads the signer's certificate to check the
     * issuer signature; null when the key is not on a curve this module knows.
     */
    val issuerKeyCurve: Curve?

    /**
     * The COSE `alg` of `issuerAuth`'s protected header; null when it is missing or is not a
     * negative integer, as every algorithm this module accepts is.
     */
    val issuerAlgorithm: Int?

    /** How the device authenticated the response. */
    val deviceAuthentication: DeviceAuthentication

    /**
     * Verifies this very document, not another reading of it: the issuer signature with the key of
     * the signer's certificate, the digests of the elements, the validity of the Mobile Security
     * Object at [at], and the device signature over the session [binding] and [nonce] describe.
     * It decides no trust: whose key the signature verifies with is for the caller to judge, by
     * [VerifiedDocument.signerCertificate] and [VerifiedDocument.signerKey].
     *
     * @throws MdocRejection for every defect of the response. Any other exception is a failure of
     *   the verification itself.
     */
    fun verify(
        binding: MdocRequestBinding,
        nonce: String,
        at: Instant,
    ): VerifiedDocument
}

/**
 * A document whose signatures and digests [UnverifiedDocument.verify] found good, for the key it
 * names. It is worth what that key is worth.
 */
internal interface VerifiedDocument {
    /** The `docType`, the same in the document and in the Mobile Security Object. */
    val docType: String

    /** The certificate, as DER, whose key the issuer signature was verified with. */
    val signerCertificate: ByteArray

    /** The key the issuer signature was verified with. */
    val signerKey: SignerKey

    /** Whether the Mobile Security Object has a `status`, of any form, readable or not. */
    val hasStatus: Boolean

    /**
     * The elements of [wanted] that the document carries, signed by the issuer: namespace, then
     * element, then value. An element that is not among them is left out, whatever its value; one
     * the device signed is never among them.
     *
     * @throws MdocRejection when one of them has a value of a type this module does not hand over,
     *   or reads as something other than what the issuer signed.
     */
    fun issuerSignedElements(wanted: Set<ElementName>): JsonObject
}

/** An elliptic curve public key as the point it is, with nothing else a JWK may say about it. */
internal data class SignerKey(
    val curve: Curve,
    val x: BigInteger,
    val y: BigInteger,
)

/** A data element of an mdoc: its identifier within its namespace. */
internal data class ElementName(
    val namespace: String,
    val element: String,
)

/** The `deviceAuth` of a document, as far as it can be read before any signature is checked. */
internal sealed interface DeviceAuthentication {
    /**
     * A `deviceSignature`. [algorithm] is the COSE `alg` of its protected header, [deviceKeyCurve]
     * the curve of the device key in the Mobile Security Object; each null when it is missing or
     * not one this module knows.
     */
    data class Signature(
        val algorithm: Int?,
        val deviceKeyCurve: Curve?,
    ) : DeviceAuthentication

    /** A `deviceMac`: it needs a reader key, which a verifier over OpenID4VP never has. */
    data object Mac : DeviceAuthentication

    /** No `deviceSigned` at all: a document not bound to a device key. */
    data object Absent : DeviceAuthentication
}

/**
 * Carries a rejection out of the verification pipeline: [MdocCredentialVerifier.verify] returns it
 * as a rejection. [detail] is one of the fixed phrases of this module, never text from the
 * presentation or from an exception; for an issuer that is not trusted, it is what the trust
 * evaluator says, if anything.
 */
internal class MdocRejection(
    val reason: RejectionReason,
    val detail: String?,
) : RuntimeException(detail)

/** Ends a verification with [reason] and the fixed phrase [detail]. */
internal fun reject(
    reason: RejectionReason,
    detail: String,
): Nothing = throw MdocRejection(reason, detail)

/**
 * Runs [block] over something a wallet sent: an exception it throws is a defect of what was sent,
 * and becomes a rejection as malformed with the fixed phrase [detail]. A [MdocRejection] keeps its
 * own reason. An interruption of the thread and a cancellation say nothing about the response,
 * and go through as they are, the thread's interrupted status set again.
 */
internal inline fun <T> rejectingDefects(
    detail: String,
    block: () -> T,
): T =
    try {
        block()
    } catch (rejection: MdocRejection) {
        throw rejection
    } catch (interruption: InterruptedException) {
        Thread.currentThread().interrupt()
        throw interruption
    } catch (cancellation: CancellationException) {
        throw cancellation
    } catch (ignored: Exception) {
        reject(RejectionReason.MALFORMED, detail)
    }
