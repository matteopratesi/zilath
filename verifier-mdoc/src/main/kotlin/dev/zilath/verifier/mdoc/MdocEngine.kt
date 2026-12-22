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
     * with no map key sent twice, a DeviceResponse version "1.0" with status 0 and exactly one
     * document, and nothing else.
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
}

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
 * as a rejection. [detail] is always one of the fixed phrases of this module, never text from
 * the presentation or from an exception.
 */
internal class MdocRejection(
    val reason: RejectionReason,
    val detail: String,
) : RuntimeException(detail)

/** Ends a verification with [reason] and the fixed phrase [detail]. */
internal fun reject(
    reason: RejectionReason,
    detail: String,
): Nothing = throw MdocRejection(reason, detail)
