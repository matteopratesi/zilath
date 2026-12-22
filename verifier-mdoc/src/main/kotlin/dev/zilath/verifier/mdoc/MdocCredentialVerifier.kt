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
import dev.zilath.verifier.core.CredentialVerifier
import dev.zilath.verifier.core.RawPresentation
import dev.zilath.verifier.core.RejectionReason
import dev.zilath.verifier.core.VerificationContext
import dev.zilath.verifier.core.VerificationResult
import java.util.Base64

/**
 * Verifies an ISO/IEC 18013-5 DeviceResponse presented over OpenID4VP: one document, issuer-signed
 * elements only.
 *
 * Not complete, and so not public yet: it runs the checks that cost nothing, before trust and
 * before any signature, and then rejects every presentation. In order:
 * 1. the context carries an [VerificationContext.mdocBinding], without which a response cannot
 *    be tied to its request;
 * 2. the presentation is within [VerificationContext.presentationLimits], before it is decoded;
 * 3. it is base64url, of at most [maxDeviceResponseBytes] bytes, and CBOR with no map key sent
 *    twice;
 * 4. it is a DeviceResponse version "1.0" with status 0 and one document ([MdocEngine.read]);
 * 5. the issuer signature and the device signature use ES256, ES384 or ES512, each on the curve
 *    its hash goes with ([isAcceptedAlgorithm]); a document with no device signature, or with a
 *    MAC, is refused.
 *
 * Every rejection's `detail` is one of the fixed [MdocPhrases]. An exception the engine throws
 * on a defect it does not look for is a rejection too; an `Error` is not caught.
 *
 * @param maxDeviceResponseBytes the largest DeviceResponse decoded, in bytes, on top of the
 *   context's limit on the text: decoding CBOR takes far more memory than the bytes it reads,
 *   since every one of them can open a map or an array of its own. The default,
 *   [DEFAULT_MAX_DEVICE_RESPONSE_BYTES], is many times a response that carries a few elements;
 *   one that carries a portrait may need more.
 * @throws IllegalArgumentException if [maxDeviceResponseBytes] is not positive.
 */
internal class MdocCredentialVerifier(
    private val engine: MdocEngine = MultipazMdocEngine(),
    private val maxDeviceResponseBytes: Int = DEFAULT_MAX_DEVICE_RESPONSE_BYTES,
) : CredentialVerifier {
    init {
        require(maxDeviceResponseBytes > 0) { "maxDeviceResponseBytes must be positive" }
    }

    override fun verify(
        presentation: RawPresentation,
        ctx: VerificationContext,
    ): VerificationResult =
        try {
            when (presentation) {
                is RawPresentation.MdocPresentation -> doVerify(presentation.deviceResponseBase64Url, ctx)
                is RawPresentation.SdJwtVcPresentation ->
                    reject(RejectionReason.UNSUPPORTED_FORMAT, MdocPhrases.NOT_AN_MDOC)
            }
        } catch (rejection: MdocRejection) {
            VerificationResult.Rejected(rejection.reason, rejection.detail)
        }

    private fun doVerify(
        encoded: String,
        ctx: VerificationContext,
    ): VerificationResult {
        if (ctx.mdocBinding == null) reject(RejectionReason.INTERNAL_ERROR, MdocPhrases.NO_BINDING)
        if (encoded.length > ctx.presentationLimits.maxLength) reject(RejectionReason.MALFORMED, MdocPhrases.TOO_LONG)
        val deviceResponse = decodeBase64Url(encoded)
        if (deviceResponse.size > maxDeviceResponseBytes) reject(RejectionReason.MALFORMED, MdocPhrases.TOO_LONG)
        val document = read(deviceResponse)
        checkAlgorithms(document)
        // Trust, the signatures and the elements come next; until they are written, nothing is accepted.
        reject(RejectionReason.UNSUPPORTED_FORMAT, MdocPhrases.NOT_COMPLETE)
    }

    private fun decodeBase64Url(encoded: String): ByteArray =
        try {
            Base64.getUrlDecoder().decode(encoded)
        } catch (ignored: IllegalArgumentException) {
            reject(RejectionReason.MALFORMED, MdocPhrases.NOT_BASE64URL)
        }

    private fun read(deviceResponse: ByteArray): UnverifiedDocument =
        try {
            engine.read(deviceResponse)
        } catch (rejection: MdocRejection) {
            throw rejection
        } catch (ignored: Exception) {
            reject(RejectionReason.MALFORMED, MdocPhrases.DOES_NOT_DECODE)
        }

    private fun checkAlgorithms(document: UnverifiedDocument) {
        if (document.issuerCertificateChain.isEmpty()) reject(RejectionReason.MALFORMED, MdocPhrases.NO_ISSUER_CHAIN)
        if (!isAcceptedAlgorithm(document.issuerAlgorithm, document.issuerKeyCurve)) {
            reject(RejectionReason.INVALID_ISSUER_SIGNATURE, MdocPhrases.ISSUER_ALGORITHM)
        }
        when (val device = document.deviceAuthentication) {
            DeviceAuthentication.Absent -> reject(RejectionReason.INVALID_KEY_BINDING, MdocPhrases.NO_DEVICE_SIGNATURE)
            DeviceAuthentication.Mac -> reject(RejectionReason.INVALID_KEY_BINDING, MdocPhrases.DEVICE_MAC)
            is DeviceAuthentication.Signature ->
                if (!isAcceptedAlgorithm(device.algorithm, device.deviceKeyCurve)) {
                    reject(RejectionReason.INVALID_KEY_BINDING, MdocPhrases.DEVICE_ALGORITHM)
                }
        }
    }

    companion object {
        /** 64 KiB: the largest DeviceResponse decoded unless the constructor says otherwise. */
        const val DEFAULT_MAX_DEVICE_RESPONSE_BYTES: Int = 64 * 1024

        /**
         * ECDSA as COSE identifies it (RFC 9053 §2.1, Table 1), each with the curve RFC 9053 suggests
         * for its hash, which is required here: ES256 on P-256, ES384 on P-384, ES512 on P-521.
         */
        private val ACCEPTED_ALGORITHMS = mapOf(-7 to Curve.P_256, -35 to Curve.P_384, -36 to Curve.P_521)

        private fun isAcceptedAlgorithm(
            algorithm: Int?,
            curve: Curve?,
        ): Boolean = curve != null && ACCEPTED_ALGORITHMS[algorithm] == curve
    }
}
