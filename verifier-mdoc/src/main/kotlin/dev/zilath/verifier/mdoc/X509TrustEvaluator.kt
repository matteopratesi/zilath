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
import com.nimbusds.jose.jwk.RSAKey
import dev.zilath.verifier.core.IssuerTrustInput
import dev.zilath.verifier.core.TrustDecision
import dev.zilath.verifier.core.TrustEvaluator
import java.security.cert.CertPathValidator
import java.security.cert.CertificateFactory
import java.security.cert.PKIXCertPathValidatorResult
import java.security.cert.PKIXParameters
import java.security.cert.TrustAnchor
import java.security.cert.X509Certificate
import java.security.interfaces.ECPublicKey
import java.security.interfaces.RSAPublicKey
import java.time.Clock
import java.util.Base64
import java.util.Date

/**
 * Issuer trust by RFC 5280 path validation (the JDK's PKIX) to a configured trust list: the
 * rule of the AltID guide, Appendix G, 11.2.
 *
 * The signer, the first certificate of the chain, is trusted when
 * - the chain contains a certificate of the trust list (the signer itself, an intermediate
 *   or a root), or above the signer a CA certificate with the name and key of a CA of the
 *   list, and the part of the chain below it is a valid path to the certificate of the list;
 *   what lies above it is not examined; or
 * - the chain is a valid path to one of the certificates of the list.
 *
 * A certificate of the list that is not a CA, such as a document signer pinned on its own, is
 * trusted only as the signer: it never vouches for a certificate below it, which the JDK's
 * PKIX would otherwise accept, since it does not ask a trust anchor to be a CA.
 *
 * Validity is checked at the instant of [clock], for the certificates of the chain that the
 * path validation covers and for the anchor, which the JDK does not check by itself: a
 * certificate of the list that is not valid then is left out, as if it were not there.
 * Revocation (CRL, OCSP) is not checked: with a pinned signer, revoking is updating the list.
 *
 * Never throws: whatever goes wrong, an empty chain, a certificate that does not decode, a
 * path that does not validate, is [TrustDecision.Untrusted] with a fixed phrase. The decision
 * carries the signer's key as the only issuer key, and the [X509TrustAnchor.docTypes] of the
 * anchor that decided as its credential types.
 */
class X509TrustEvaluator(
    anchors: List<X509TrustAnchor>,
    private val clock: Clock,
) : TrustEvaluator {
    private val anchors: List<X509TrustAnchor> = anchors.toList()

    override fun evaluate(issuerChain: IssuerTrustInput): TrustDecision =
        try {
            decide(issuerChain.certificateChain)
        } catch (ignored: Exception) {
            // Whatever the cause, the answer is the same, and the detail is a fixed phrase: the
            // exception's text would quote a certificate, which someone else wrote.
            untrusted(REASON_NOT_TRUSTED)
        }

    private fun decide(encodedChain: List<String>): TrustDecision {
        if (encodedChain.isEmpty()) return untrusted(REASON_EMPTY_CHAIN)
        val chain = encodedChain.map(::certificateOf)
        val at = Date(clock.millis())
        // An anchor that is not valid now decides nothing. PKIX would not check it, and an expired
        // CA must not be the one a chain is held against when a renewed one would validate it.
        val valid = anchors.filter { it.isValidAt(at) }
        val match =
            chain.withIndex().firstNotNullOfOrNull { (index, certificate) ->
                valid.anchorFor(certificate, index)?.let { index to it }
            }
        val anchor: X509TrustAnchor
        if (match != null) {
            val (position, found) = match
            if (position > 0) validatePath(chain.subList(0, position), setOf(TrustAnchor(found.certificate, null)), at)
            anchor = found
        } else {
            // PKIX does not ask a trust anchor to be a CA: the anchors that are not stay out.
            val caAnchors = valid.filter { it.isCa }
            // No usable CA in the list: nothing to validate a path to, and evaluate() says untrusted.
            check(caAnchors.isNotEmpty()) { "no valid CA anchor to validate a path to" }
            val result = validatePath(chain, caAnchors.map { TrustAnchor(it.certificate, null) }.toSet(), at)
            val decided = result.trustAnchor.trustedCert
            anchor = caAnchors.first { it.certificate == decided }
        }
        return TrustDecision.Trusted(listOf(publicJwkOf(chain.first())), anchor.docTypes)
    }

    /**
     * The anchor that [certificate], at [index] of the chain, stands for: one with the same bytes,
     * or else, above the signer, a CA with the same name and key as [certificate], itself a CA
     * certificate: a CA renewed with its key, whose old certificate the issuer still sends. For
     * path validation an anchor is a name and a key (RFC 5280 §6.1.1 (d)), so the certificate is
     * set aside and the anchor takes its place.
     *
     * Only the signer may be matched by an anchor that is not a CA: a pinned document signer
     * vouches for itself, never for a certificate its key happened to sign. The signer is never
     * matched by name and key: it would then be trusted with none of its own fields examined,
     * its dates and key usage included.
     */
    private fun List<X509TrustAnchor>.anchorFor(
        certificate: X509Certificate,
        index: Int,
    ): X509TrustAnchor? =
        firstOrNull { it.certificate == certificate && (index == 0 || it.isCa) }
            ?: firstOrNull { index > 0 && certificate.isCaCertificate && it.isCa && it.hasNameAndKeyOf(certificate) }

    private fun X509TrustAnchor.hasNameAndKeyOf(other: X509Certificate): Boolean =
        certificate.subjectX500Principal == other.subjectX500Principal &&
            certificate.publicKey.encoded.contentEquals(other.publicKey.encoded)

    /**
     * The signer's public key as a JWK, built from the key itself: Nimbus' `JWK.parse` of an
     * X.509 certificate needs Bouncy Castle for EC keys, which is not a runtime dependency of
     * this module, and its absence would surface as an Error that [evaluate] does not catch.
     */
    private fun publicJwkOf(certificate: X509Certificate): JWK =
        when (val key = certificate.publicKey) {
            is ECPublicKey -> {
                val curve = requireNotNull(Curve.forECParameterSpec(key.params)) { "unsupported EC curve" }
                ECKey.Builder(curve, key).build()
            }
            is RSAPublicKey -> RSAKey.Builder(key).build()
            else -> throw IllegalArgumentException("unsupported issuer key type")
        }

    private fun certificateOf(encoded: String): X509Certificate =
        CertificateFactory
            .getInstance("X.509")
            .generateCertificate(Base64.getDecoder().decode(encoded).inputStream()) as X509Certificate

    private fun validatePath(
        path: List<X509Certificate>,
        trusted: Set<TrustAnchor>,
        at: Date,
    ): PKIXCertPathValidatorResult {
        val parameters =
            PKIXParameters(trusted).apply {
                isRevocationEnabled = false
                date = at
            }
        val certPath = CertificateFactory.getInstance("X.509").generateCertPath(path)
        return CertPathValidator.getInstance("PKIX").validate(certPath, parameters) as PKIXCertPathValidatorResult
    }

    private fun untrusted(reason: String) = TrustDecision.Untrusted(reason)

    /** A CA certificate by its basic constraints (RFC 5280 §4.2.1.9); a missing extension is not one. */
    private val X509Certificate.isCaCertificate: Boolean get() = basicConstraints >= 0

    private val X509TrustAnchor.isCa: Boolean get() = certificate.isCaCertificate

    private fun X509TrustAnchor.isValidAt(at: Date): Boolean = runCatching { certificate.checkValidity(at) }.isSuccess

    private companion object {
        const val REASON_EMPTY_CHAIN = "the issuer sent no certificate chain"
        const val REASON_NOT_TRUSTED = "the issuer certificate chain is not trusted"
    }
}
