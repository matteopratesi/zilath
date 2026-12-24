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
import dev.zilath.verifier.core.CredentialFormat
import dev.zilath.verifier.core.CredentialVerifier
import dev.zilath.verifier.core.DisclosedClaims
import dev.zilath.verifier.core.InternalZilathApi
import dev.zilath.verifier.core.IssuerTrustInput
import dev.zilath.verifier.core.MdocRequestBinding
import dev.zilath.verifier.core.RawPresentation
import dev.zilath.verifier.core.RejectionReason
import dev.zilath.verifier.core.RequestedClaim
import dev.zilath.verifier.core.TrustDecision
import dev.zilath.verifier.core.TrustEvaluator
import dev.zilath.verifier.core.VerificationContext
import dev.zilath.verifier.core.VerificationResult
import dev.zilath.verifier.core.boundedPrintable
import dev.zilath.verifier.core.requestedClaimsOf
import java.util.Base64

/**
 * Verifies an ISO/IEC 18013-5 DeviceResponse presented over OpenID4VP: one document, issuer-signed
 * elements only. The checks, in order:
 * 1. the context says what the response answers: [VerificationContext.mdocBinding], and
 *    [VerificationContext.requestedClaims] with every path a namespace and an element. Without
 *    them the rejection is [RejectionReason.INTERNAL_ERROR], since the fault is the caller's;
 * 2. the presentation is no longer than the `maxLength` of
 *    [VerificationContext.presentationLimits], before it is decoded;
 * 3. it is base64url, of at most `maxDeviceResponseBytes` bytes, and CBOR with every integer and
 *    length in its shortest form, no map key sent twice, none that is an array, a map, a tag or a
 *    string of indefinite length, no more than 32 arrays, maps and tags one inside another, the
 *    embedded CBOR included, nor a COSE header or key of more than 32 labels;
 * 4. it is a DeviceResponse version "1.0" with status 0 and one document, whose Mobile Security
 *    Object is version "1.0" too;
 * 5. the document carries from one to 8 certificates of its issuer, and the issuer signature and
 *    the device signature use ES256, ES384 or ES512, or their fully specified forms ESP256,
 *    ESP384 and ESP512 (RFC 9864), each on the curve its hash goes with; a document with no device
 *    signature, or with a MAC, is refused;
 * 6. the [TrustEvaluator] trusts the issuer, by the certificates the document carries;
 * 7. the issuer signature, the digests of the elements, the validity of the document at the
 *    instant of [VerificationContext.clock], and the device signature, which covers the nonce,
 *    the `client_id` and the `response_uri` of the request, and the key its response is encrypted
 *    to, if it is;
 * 8. the key the issuer signature was verified with is one the evaluator returned;
 * 9. the evaluator lets this issuer vouch for the document type, and it is the type requested;
 * 10. the document has no `status`: how to check one is not written yet, and a credential that may
 *    be revoked is not accepted;
 * 11. the elements requested are there, as [VerificationContext.requestedClaims] has it.
 *
 * [VerificationResult.Verified.claims] holds the requested elements that the issuer signed, as
 * `{namespace: {element: value}}`, and nothing else: not an element that was not requested, not
 * one the device signed, not a date of the document. A boolean, an integer that fits a `Long`, a
 * text string, a `tdate` and a `full-date` are handed over, the dates as text. A requested element
 * with a value of any other type rejects the presentation, even when another combination of
 * `claim_sets` would do without it.
 *
 * What differs from the SD-JWT VC verifier:
 * - [VerificationContext.expectedAudiences], [VerificationContext.expectedVcts] and
 *   [VerificationContext.keyBindingMaxAge] are not read: the device signature is over the request
 *   itself, and the type requested is that of the binding;
 * - the other two of [VerificationContext.presentationLimits], which are about disclosures, are
 *   not read either;
 * - [VerificationContext.statusChecker] is never asked;
 * - the validity of the document has no tolerance for a clock that is behind or ahead, and no
 *   ceiling on how far it may reach.
 *
 * The date the Mobile Security Object says it was signed, `signed`, has to lie within the validity
 * of the signer's certificate, both ends included, as ISO/IEC 18013-5 §9.3.1 has a reader check: a
 * document dated before the `notBefore` of its certificate, or after its `notAfter`, is rejected
 * with [RejectionReason.INVALID_ISSUER_SIGNATURE], whatever the evaluator says. An issuer that
 * dates its documents back would meet it after changing its certificate.
 *
 * Whether the signer's certificate is valid now, rather than when it signed, is for the
 * [TrustEvaluator] to say: [X509TrustEvaluator] checks it, one that only pins keys may not.
 *
 * The certificates the document carries also have to pass the validation of the mdoc library
 * underneath, whatever the evaluator says of them. Not supported: a chain with a critical extension
 * other than key usage, basic constraints, extended key usage and subject alternative name in any
 * of its certificates, which includes a CA with name constraints, since RFC 5280 has them marked
 * critical; a CA certificate without a key usage, or with a brainpool key; a certificate signed
 * with RSASSA-PSS that is sent with the one above it; a self-issued certificate of a key rollover
 * under a root whose path length leaves no room for it, though RFC 5280 does not count it.
 * Such a document is rejected with [RejectionReason.INVALID_ISSUER_SIGNATURE] even when the
 * evaluator trusts its issuer, and no choice of anchor changes that. What concerns the
 * certificates above the signer's is avoided by an issuer that sends the signer's alone.
 *
 * Nor is a Mobile Security Object whose `keyAuthorizations` is present and empty, or holds an empty
 * `nameSpaces`, `dataElements` or list of elements: it is rejected with
 * [RejectionReason.MALFORMED].
 *
 * Every rejection's `detail` is one of the fixed `MdocPhrases`, except the reason the evaluator
 * gives for not trusting an issuer, which is cut and made printable. An exception about the
 * response is a rejection too; an interruption of the thread, a cancellation and an `Error` are
 * not caught.
 */
@OptIn(InternalZilathApi::class)
class MdocCredentialVerifier internal constructor(
    private val engine: MdocEngine,
    private val maxDeviceResponseBytes: Int = DEFAULT_MAX_DEVICE_RESPONSE_BYTES,
) : CredentialVerifier {
    /**
     * @param maxDeviceResponseBytes the largest DeviceResponse decoded, in bytes, on top of the
     *   context's limit on the text: decoding CBOR takes far more memory than the bytes it reads,
     *   since every one of them can open a map or an array of its own. The default,
     *   [DEFAULT_MAX_DEVICE_RESPONSE_BYTES], is many times a response that carries a few elements;
     *   one that carries a portrait may need more. Raise it no further than that takes: everything
     *   within it is decoded, at a cost in time and memory that grows with its size, before its
     *   issuer is known to be trusted. The shapes of CBOR known to cost far more than their size
     *   are refused before that.
     * @throws IllegalArgumentException if [maxDeviceResponseBytes] is not positive.
     */
    constructor(
        maxDeviceResponseBytes: Int = DEFAULT_MAX_DEVICE_RESPONSE_BYTES,
    ) : this(MultipazMdocEngine(), maxDeviceResponseBytes)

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
    ): VerificationResult.Verified {
        val binding = ctx.mdocBinding ?: reject(RejectionReason.INTERNAL_ERROR, MdocPhrases.NO_BINDING)
        val requested = ctx.requestedClaims ?: reject(RejectionReason.INTERNAL_ERROR, MdocPhrases.NO_REQUEST)
        val elements = requested.claims.map(::elementNameOf).toSet()
        if (encoded.length > ctx.presentationLimits.maxLength) reject(RejectionReason.MALFORMED, MdocPhrases.TOO_LONG)
        val deviceResponse = decodeBase64Url(encoded)
        if (deviceResponse.size > maxDeviceResponseBytes) reject(RejectionReason.MALFORMED, MdocPhrases.TOO_LONG)
        val document = rejectingDefects(MdocPhrases.DOES_NOT_DECODE) { engine.read(deviceResponse) }
        checkAlgorithms(document)
        val trusted = trustedIssuer(document, ctx.trustEvaluator)
        val verified = document.verify(binding, ctx.expectedNonce, ctx.clock.instant())
        checkSigner(document, verified, trusted)
        checkDocType(verified, trusted, binding)
        if (verified.hasStatus) reject(RejectionReason.STATUS_CHECK_FAILED, MdocPhrases.HAS_STATUS)
        val claims =
            requestedClaimsOf(verified.issuerSignedElements(elements), requested)
                ?: reject(RejectionReason.QUERY_NOT_SATISFIED, MdocPhrases.NOT_WHAT_WAS_REQUESTED)
        return VerificationResult.Verified(DisclosedClaims(claims))
    }

    private fun decodeBase64Url(encoded: String): ByteArray =
        try {
            Base64.getUrlDecoder().decode(encoded)
        } catch (ignored: IllegalArgumentException) {
            reject(RejectionReason.MALFORMED, MdocPhrases.NOT_BASE64URL)
        }

    private fun checkAlgorithms(document: UnverifiedDocument) {
        if (document.issuerCertificateChain.isEmpty()) reject(RejectionReason.MALFORMED, MdocPhrases.NO_ISSUER_CHAIN)
        if (document.issuerCertificateChain.size > MAX_ISSUER_CERTIFICATES) {
            reject(RejectionReason.MALFORMED, MdocPhrases.CHAIN_TOO_LONG)
        }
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

    private fun trustedIssuer(
        document: UnverifiedDocument,
        trustEvaluator: TrustEvaluator,
    ): TrustDecision.Trusted {
        val chain = document.issuerCertificateChain.map { Base64.getEncoder().encodeToString(it) }
        // An mdoc names its issuer by the certificates alone.
        val issuer =
            IssuerTrustInput(
                issuer = null,
                keyId = null,
                certificateChain = chain,
                format = CredentialFormat.MDOC,
            )
        return when (val decision = trustEvaluator.evaluate(issuer)) {
            is TrustDecision.Trusted -> decision
            // The one detail this module does not write itself.
            is TrustDecision.Untrusted ->
                throw MdocRejection(RejectionReason.UNTRUSTED_ISSUER, decision.reason?.let(::boundedPrintable))
        }
    }

    /**
     * The issuer signature verified with the key of the certificate trust was asked for, and that
     * key is one the evaluator returned. The two can differ: an evaluator reads the certificate with
     * a parser of its own, or does not read it at all and returns the keys it pins, and a
     * certificate anybody can make verifies a signature by the key it holds.
     */
    private fun checkSigner(
        document: UnverifiedDocument,
        verified: VerifiedDocument,
        trusted: TrustDecision.Trusted,
    ) {
        if (!verified.signerCertificate.contentEquals(document.issuerCertificateChain.first())) {
            reject(RejectionReason.INTERNAL_ERROR, MdocPhrases.OTHER_CERTIFICATE)
        }
        if (trusted.issuerKeys.isEmpty()) reject(RejectionReason.UNTRUSTED_ISSUER, MdocPhrases.NO_ISSUER_KEYS)
        val signerKey = verified.signerKey
        if (trusted.issuerKeys.none { isSameKey(it, signerKey) }) {
            reject(RejectionReason.UNTRUSTED_ISSUER, MdocPhrases.OTHER_KEY)
        }
    }

    private fun checkDocType(
        verified: VerifiedDocument,
        trusted: TrustDecision.Trusted,
        binding: MdocRequestBinding,
    ) {
        val authorised = trusted.credentialTypes
        if (authorised != null && verified.docType !in authorised) {
            reject(RejectionReason.UNTRUSTED_ISSUER, MdocPhrases.TYPE_NOT_AUTHORISED)
        }
        if (verified.docType != binding.docType) {
            reject(RejectionReason.UNSUPPORTED_FORMAT, MdocPhrases.OTHER_TYPE)
        }
    }

    companion object {
        /**
         * The most certificates of `x5chain`: the signer and the authorities above it, which in a
         * real chain are a few. Each is verified against the next, so their number is bounded
         * before anyone does it.
         */
        private const val MAX_ISSUER_CERTIFICATES = 8

        /** 64 KiB: the largest DeviceResponse decoded unless the constructor says otherwise. */
        const val DEFAULT_MAX_DEVICE_RESPONSE_BYTES: Int = 64 * 1024

        /**
         * ECDSA as COSE identifies it, by two names each. ES256, ES384 and ES512 (RFC 9053 §2.1,
         * Table 1) go with the curve RFC 9053 suggests for their hash, which is required here:
         * P-256, P-384 and P-521. ESP256, ESP384 and ESP512 (RFC 9864) name that curve themselves.
         */
        private val ACCEPTED_ALGORITHMS =
            mapOf(
                -7 to Curve.P_256,
                -35 to Curve.P_384,
                -36 to Curve.P_521,
                -9 to Curve.P_256,
                -51 to Curve.P_384,
                -52 to Curve.P_521,
            )

        private fun isAcceptedAlgorithm(
            algorithm: Int?,
            curve: Curve?,
        ): Boolean = curve != null && ACCEPTED_ALGORITHMS[algorithm] == curve

        /** Whether [key] is the point [signer] is, whatever else the JWK says: its id, its use, its certificates. */
        private fun isSameKey(
            key: JWK,
            signer: SignerKey,
        ): Boolean =
            key is ECKey &&
                key.curve == signer.curve &&
                key.x.decodeToBigInteger() == signer.x &&
                key.y.decodeToBigInteger() == signer.y

        /**
         * The element [claim] asks for. A path of any other shape would select a whole namespace,
         * or a part of a value this module hands over whole.
         */
        private fun elementNameOf(claim: RequestedClaim): ElementName {
            val names = claim.path.map { (it as? ClaimPathSegment.Key)?.name }
            val namespace = names.getOrNull(0)
            val element = names.getOrNull(1)
            if (names.size != 2 || namespace == null || element == null) {
                reject(RejectionReason.INTERNAL_ERROR, MdocPhrases.NOT_AN_ELEMENT)
            }
            return ElementName(namespace, element)
        }
    }
}
