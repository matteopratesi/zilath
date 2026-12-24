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
import dev.zilath.verifier.core.CredentialFormat
import dev.zilath.verifier.core.IssuerTrustInput
import dev.zilath.verifier.core.TrustDecision
import dev.zilath.verifier.core.TrustEvaluator
import java.nio.ByteBuffer
import java.security.AlgorithmParameters
import java.security.GeneralSecurityException
import java.security.cert.CertPathValidator
import java.security.cert.CertPathValidatorException
import java.security.cert.CertificateFactory
import java.security.cert.PKIXParameters
import java.security.cert.TrustAnchor
import java.security.cert.X509Certificate
import java.security.interfaces.ECPublicKey
import java.security.interfaces.RSAPublicKey
import java.security.spec.PSSParameterSpec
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
 *   list, and the part of the chain below it is a valid path to a certificate of the list it
 *   stands for; the certificates are tried from the signer up, and what lies above the one
 *   that decides is not examined; or else
 * - the chain is a valid path to one of the CA certificates of the list, the first in the
 *   order of the list to which it is.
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
 * RFC 5280 takes a trust anchor as a name and a key (§6.1.1 (d)), and the JDK's PKIX applies
 * neither the path length of an anchor's basic constraints nor its name constraints, and
 * refuses an anchor given with name constraints. This class applies both, as RFC 5280 §6.2
 * lets an implementation further limit the paths that begin with an anchor:
 * - the validated path below an anchor may hold no more certificates that are not
 *   self-issued, the signer left out, than the anchor's path length (§4.2.1.9);
 * - a self-signed CA certificate of the list with a name constraints extension is put at the
 *   top of the path it validates, below an anchor made of its own name and key, though §6.1
 *   would leave it out of the path. The JDK then processes it as any CA certificate of the
 *   path, its key usage and name constraints included.
 *
 * A signer pinned on its own has no path below it: nothing applies.
 *
 * Of the certificates below an anchor, the signer included, none may be signed with MD2, MD4,
 * MD5 or SHA-1, nor have an RSA key of less than 2048 bits. The anchor's own signature and a
 * signer pinned on its own are not held to this.
 *
 * A CA whose key is on a curve the JDK does not have, such as the brainpool ones, cannot vouch for
 * a path: pin the signer instead.
 *
 * It answers for an mdoc only: the certificates of an mdoc name its issuer, while those of an
 * SD-JWT VC would also have to be tied to its `iss`, which is not checked here. A request for any
 * other [IssuerTrustInput.format] is [TrustDecision.Untrusted] before a certificate is read.
 *
 * Never throws: whatever goes wrong, an empty chain, a certificate that does not decode or is not
 * DER, a path that does not validate or that runs out of stack, is [TrustDecision.Untrusted]
 * with a fixed phrase. The decision carries the signer's key as the only issuer key, and the
 * [X509TrustAnchor.docTypes] of the anchor that decided as its credential types.
 *
 * @throws IllegalArgumentException when two anchors with the same subject name and the same
 *   public key have different doc types, which would make the credential types depend on which
 *   of them decides; or when a CA anchor has name constraints that do not decode, or is not
 *   self-signed, so that they could not be applied.
 */
class X509TrustEvaluator(
    anchors: List<X509TrustAnchor>,
    private val clock: Clock,
) : TrustEvaluator {
    private val anchors: List<X509TrustAnchor> = anchors.toList()

    /** The CA certificates of the list with name constraints, which go at the top of their paths. */
    private val constrained: Set<X509Certificate>

    init {
        val sameIssuer =
            this.anchors.groupBy {
                it.certificate.subjectX500Principal to ByteBuffer.wrap(it.certificate.publicKey.encoded)
            }
        require(sameIssuer.values.all { group -> group.map { it.docTypes }.distinct().size == 1 }) {
            "anchors with the same name and key must have the same doc types"
        }
        constrained =
            this.anchors
                .map { it.certificate }
                .filter { it.isCaCertificate && it.getExtensionValue(NAME_CONSTRAINTS_OID) != null }
                .toSet()
        for (certificate in constrained) {
            require(certificate.isSelfSigned) { "name constraints are applied only for a self-signed CA anchor" }
            // The JDK reads the extension again when it validates a path: one that does not decode
            // would not constrain it. TrustAnchor decodes it here, and refuses it now.
            TrustAnchor(certificate, nameConstraintsOf(certificate))
        }
    }

    override fun evaluate(issuerChain: IssuerTrustInput): TrustDecision {
        if (issuerChain.format != CredentialFormat.MDOC) return untrusted(REASON_NOT_AN_MDOC)
        return try {
            decide(issuerChain.certificateChain)
        } catch (ignored: Exception) {
            // Whatever the cause, the answer is the same, and the detail is a fixed phrase: the
            // exception's text would quote a certificate, which someone else wrote.
            untrusted(REASON_NOT_TRUSTED)
        } catch (ignored: StackOverflowError) {
            // Certificates are parsed by recursion, and this one was written by someone else.
            untrusted(REASON_NOT_TRUSTED)
        }
    }

    private fun decide(encodedChain: List<String>): TrustDecision {
        if (encodedChain.isEmpty()) return untrusted(REASON_EMPTY_CHAIN)
        val chain = encodedChain.map(::certificateOf)
        val at = Date(clock.millis())
        // An anchor that is not valid now decides nothing. PKIX would not check it, and an expired
        // CA must not be the one a chain is held against when a renewed one would validate it.
        val valid = anchors.filter { it.isValidAt(at) }
        val anchor =
            chain.indices.firstNotNullOfOrNull { position ->
                val candidates = valid.anchorsFor(chain[position], position)
                // The signer itself is on the list: there is no path below it to validate.
                if (position == 0) {
                    candidates.firstOrNull()
                } else {
                    val below = chain.subList(0, position)
                    candidates.firstOrNull { validates(below, it, at) }
                }
            }
                // PKIX does not ask a trust anchor to be a CA: the anchors that are not stay out.
                ?: valid.firstOrNull { it.isCa && validates(chain, it, at) }
                // None that validates the chain: nothing decides, and evaluate() says untrusted.
                ?: error("no anchor validates the chain")
        return TrustDecision.Trusted(listOf(publicJwkOf(chain.first())), anchor.docTypes)
    }

    /**
     * The anchors that [certificate], at [index] of the chain, stands for, in the order they are
     * tried: those with the same bytes, then, above the signer, the CAs with the same name and
     * key as [certificate], itself a CA certificate: a CA renewed with its key, whose old
     * certificate the issuer still sends. For path validation an anchor is a name and a key
     * (RFC 5280 §6.1.1 (d)), so the certificate is set aside and the anchor takes its place.
     * Anchors with one name and key may differ in path length or name constraints, so each is
     * tried until one validates the path below; when none does, the certificates above are tried.
     *
     * Only the signer may be matched by an anchor that is not a CA: a pinned document signer
     * vouches for itself, never for a certificate its key happened to sign. The signer is never
     * matched by name and key: it would then be trusted with none of its own fields examined,
     * its dates and key usage included.
     */
    private fun List<X509TrustAnchor>.anchorsFor(
        certificate: X509Certificate,
        index: Int,
    ): List<X509TrustAnchor> =
        (
            filter { it.certificate == certificate && (index == 0 || it.isCa) } +
                filter { index > 0 && certificate.isCaCertificate && it.isCa && it.hasNameAndKeyOf(certificate) }
        ).distinct()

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

    /**
     * The certificate [encoded] is the DER of. Only a SEQUENCE of definite length is handed to the
     * JDK, which also reads PEM text, and follows one of indefinite length by recursion, as deep
     * as its sender nested it. DER has no indefinite length, so no certificate is refused.
     */
    private fun certificateOf(encoded: String): X509Certificate {
        val der = Base64.getDecoder().decode(encoded)
        require(der.size >= 2 && der[0] == DER_SEQUENCE && der[1] != INDEFINITE_LENGTH) { "not a DER certificate" }
        return CertificateFactory.getInstance("X.509").generateCertificate(der.inputStream()) as X509Certificate
    }

    private fun validates(
        path: List<X509Certificate>,
        anchor: X509TrustAnchor,
        at: Date,
    ): Boolean =
        try {
            validatePath(path, anchor, at)
            true
        } catch (ignored: GeneralSecurityException) {
            false
        }

    /**
     * Validates [path], signer first, to [anchor], and holds it to the anchor's path length. The
     * JDK refuses a trust anchor with name constraints, so an anchor that has them goes at the top
     * of the path, below its own name and key, where the JDK applies them as for any CA
     * certificate of the path.
     */
    private fun validatePath(
        path: List<X509Certificate>,
        anchor: X509TrustAnchor,
        at: Date,
    ) {
        checkStrength(path)
        val certificate = anchor.certificate
        val (certificates, trusted) =
            if (certificate in constrained) {
                path + certificate to TrustAnchor(certificate.subjectX500Principal, certificate.publicKey, null)
            } else {
                path to TrustAnchor(certificate, null)
            }
        val parameters =
            PKIXParameters(setOf(trusted)).apply {
                isRevocationEnabled = false
                date = at
            }
        val certPath = CertificateFactory.getInstance("X.509").generateCertPath(certificates)
        CertPathValidator.getInstance("PKIX").validate(certPath, parameters)
        checkPathLength(path, anchor)
    }

    private fun untrusted(reason: String) = TrustDecision.Untrusted(reason)

    /** A CA certificate by its basic constraints (RFC 5280 §4.2.1.9); a missing extension is not one. */
    private val X509Certificate.isCaCertificate: Boolean get() = basicConstraints >= 0

    private val X509TrustAnchor.isCa: Boolean get() = certificate.isCaCertificate

    private val X509Certificate.isSelfSigned: Boolean
        get() =
            subjectX500Principal == issuerX500Principal &&
                try {
                    verify(publicKey)
                    true
                } catch (ignored: GeneralSecurityException) {
                    false
                }

    private companion object {
        /**
         * The path length of the anchor's basic constraints (RFC 5280 §4.2.1.9): the most
         * certificates that are not self-issued it allows between itself and the signer, the first
         * certificate of [path], which is not counted.
         */
        fun checkPathLength(
            path: List<X509Certificate>,
            anchor: X509TrustAnchor,
        ) {
            val counted = path.drop(1).count { it.subjectX500Principal != it.issuerX500Principal }
            if (counted > anchor.certificate.basicConstraints) {
                throw CertPathValidatorException("the path is longer than the anchor allows")
            }
        }

        /**
         * Refuses a certificate of [path], the ones below an anchor, signed with a hash that is
         * broken or holding an RSA key that is too short. Checked here: what the JDK's PKIX
         * refuses depends on its security properties and on the providers installed.
         */
        fun checkStrength(path: List<X509Certificate>) {
            for (certificate in path) {
                if (isSignedWithBrokenHash(certificate)) {
                    throw CertPathValidatorException("a certificate is signed with a broken hash")
                }
                val key = certificate.publicKey
                if (key is RSAPublicKey && key.modulus.bitLength() < MIN_RSA_BITS) {
                    throw CertPathValidatorException("a certificate has an RSA key that is too short")
                }
            }
        }

        /** RSASSA-PSS names its hash in its parameters, where SHA-1 is the one left unsaid. */
        fun isSignedWithBrokenHash(certificate: X509Certificate): Boolean {
            val encoded = certificate.sigAlgParams
            return when {
                certificate.sigAlgOID != RSASSA_PSS_OID -> certificate.sigAlgOID in BROKEN_SIGNATURE_OIDS
                encoded == null -> true
                else -> {
                    val parameters = AlgorithmParameters.getInstance("RSASSA-PSS").apply { init(encoded) }
                    parameters.getParameterSpec(PSSParameterSpec::class.java).digestAlgorithm in BROKEN_PSS_HASHES
                }
            }
        }

        fun X509TrustAnchor.hasNameAndKeyOf(other: X509Certificate): Boolean =
            certificate.subjectX500Principal == other.subjectX500Principal &&
                certificate.publicKey.encoded.contentEquals(other.publicKey.encoded)

        fun X509TrustAnchor.isValidAt(at: Date): Boolean = runCatching { certificate.checkValidity(at) }.isSuccess

        const val NAME_CONSTRAINTS_OID = "2.5.29.30"
        const val RSASSA_PSS_OID = "1.2.840.113549.1.1.10"
        const val MIN_RSA_BITS = 2048

        /** The signature algorithms over MD2, MD4, MD5 or SHA-1, with their older identifiers. */
        val BROKEN_SIGNATURE_OIDS =
            setOf(
                "1.2.840.113549.1.1.2", // md2WithRSAEncryption
                "1.2.840.113549.1.1.3", // md4WithRSAEncryption
                "1.2.840.113549.1.1.4", // md5WithRSAEncryption
                "1.2.840.113549.1.1.5", // sha1WithRSAEncryption
                "1.3.14.3.2.3", // md5WithRSA
                "1.3.14.3.2.29", // sha1WithRSA
                "1.2.840.10040.4.3", // dsa-with-sha1
                "1.3.14.3.2.27", // dsaWithSHA1
                "1.2.840.10045.4.1", // ecdsa-with-SHA1
            )
        val BROKEN_PSS_HASHES = setOf("MD2", "MD5", "SHA-1")
        const val DER_SEQUENCE: Byte = 0x30
        const val INDEFINITE_LENGTH: Byte = -128
        const val DER_OCTET_STRING = 0x04
        const val DER_LONG_FORM = 0x80
        const val BYTE_MASK = 0xFF
        const val LONG_FORM_MASK = 0x7F
        const val MAX_LENGTH_BYTES = 4
        const val BITS_PER_BYTE = 8

        /**
         * The DER value of the certificate's NameConstraints extension, or null when it has none.
         * `getExtensionValue` returns it wrapped in an OCTET STRING, which is removed here.
         */
        fun nameConstraintsOf(certificate: X509Certificate): ByteArray? =
            certificate.getExtensionValue(NAME_CONSTRAINTS_OID)?.let(::unwrapOctetString)

        /** The content of [der], which must be one OCTET STRING and nothing else. */
        fun unwrapOctetString(der: ByteArray): ByteArray {
            require(der.size >= 2 && (der[0].toInt() and BYTE_MASK) == DER_OCTET_STRING) { "not an OCTET STRING" }
            val first = der[1].toInt() and BYTE_MASK
            var offset = 2
            var length = first.toLong()
            if (first >= DER_LONG_FORM) {
                val count = first and LONG_FORM_MASK
                require(count in 1..MAX_LENGTH_BYTES && der.size >= offset + count) { "bad length" }
                length = 0
                repeat(count) { length = (length shl BITS_PER_BYTE) or (der[offset++].toLong() and BYTE_MASK.toLong()) }
            }
            require(length == (der.size - offset).toLong()) { "the length does not match the content" }
            return der.copyOfRange(offset, der.size)
        }

        const val REASON_NOT_AN_MDOC = "the trust list answers for an mdoc only"
        const val REASON_EMPTY_CHAIN = "the issuer sent no certificate chain"
        const val REASON_NOT_TRUSTED = "the issuer certificate chain is not trusted"
    }
}
