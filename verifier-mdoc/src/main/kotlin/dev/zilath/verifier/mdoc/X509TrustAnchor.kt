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
 * trusts everyone that CA certifies, now and later, to issue the document types of the anchor:
 * nothing here tells a document signer from a web server, so a signature by the certificate of a
 * web site would do. Put a CA on the list only when all it certifies is document signers. For an
 * issuer whose certificate comes from a public CA, the anchor is the certificate of the signer.
 */
data class X509TrustAnchor(
    val certificate: X509Certificate,
    /**
     * The document types this anchor may vouch for, as the `credentialTypes` of the trust
     * decision; null when it is one known issuer, pinned, and no type is restricted. An empty
     * set authorises nothing.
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
