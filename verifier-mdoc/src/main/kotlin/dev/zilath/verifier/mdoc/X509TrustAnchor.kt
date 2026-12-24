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

import java.io.ByteArrayInputStream
import java.security.cert.CertificateException
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate

/**
 * One certificate of an X.509 trust list: a root, an intermediate, or the document signer
 * itself (AltID guide, Appendix G, 11.2). [X509TrustEvaluator] trusts an issuer whose chain
 * contains this certificate, or leads to it by RFC 5280 path validation.
 *
 * The library ships no anchors: the list is the integrator's decision. A CA certificate on it
 * trusts everyone that CA certifies, now and later, to issue the document types of the anchor.
 * The extended key usage of a certificate is not looked at, so nothing here tells a document
 * signer from a web server: a signature by the certificate of a web site would do, even one whose
 * critical extended key usage names that purpose alone. Where an issuer's CA marks its document
 * signers (ISO/IEC 18013-5: `1.0.18013.5.1.2`), a `TrustEvaluator` of your own can require it.
 * Put a CA on the list only when all it certifies is document signers. For an issuer whose
 * certificate comes from a public CA, the anchor is the certificate of the signer.
 *
 * An entry only adds trust, it never takes any away: an issuer is trusted for the document types
 * of every entry that vouches for it, together. An entry for a signer whose CA is listed too does
 * not limit it, neither with fewer types nor with an empty set, and the one way to exclude a
 * signer that a listed CA certifies is to remove the CA.
 */
data class X509TrustAnchor(
    val certificate: X509Certificate,
    /**
     * The document types this anchor adds to the `credentialTypes` of the trust decision for the
     * issuers it vouches for; null when no type is restricted, as for one known issuer, pinned,
     * and then no other entry restricts them either. An empty set adds none: an issuer that only
     * such entries vouch for is authorised for nothing.
     */
    val docTypes: Set<String>? = null,
) {
    companion object {
        /**
         * The certificates of [pem], one anchor each, all with the same [docTypes]. Every
         * certificate in the text becomes one: to pin a signer pass its certificate alone, since
         * a file with its chain would also trust everyone its CA certifies.
         *
         * @throws IllegalArgumentException when [pem] holds no certificate or is not valid PEM.
         */
        fun fromPem(
            pem: String,
            docTypes: Set<String>? = null,
        ): List<X509TrustAnchor> {
            val certificates =
                try {
                    CertificateFactory
                        .getInstance("X.509")
                        .generateCertificates(ByteArrayInputStream(pem.toByteArray(Charsets.US_ASCII)))
                } catch (e: CertificateException) {
                    throw IllegalArgumentException("the trust list is not a valid PEM certificate list", e)
                }
            require(certificates.isNotEmpty()) { "the trust list holds no certificate" }
            return certificates.map { X509TrustAnchor(it as X509Certificate, docTypes) }
        }
    }
}
