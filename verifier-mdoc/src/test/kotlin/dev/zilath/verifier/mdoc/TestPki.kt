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

import org.bouncycastle.asn1.DERNull
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.AuthorityKeyIdentifier
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.ExtendedKeyUsage
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.GeneralName
import org.bouncycastle.asn1.x509.GeneralSubtree
import org.bouncycastle.asn1.x509.KeyPurposeId
import org.bouncycastle.asn1.x509.KeyUsage
import org.bouncycastle.asn1.x509.NameConstraints
import org.bouncycastle.asn1.x509.SubjectKeyIdentifier
import org.bouncycastle.cert.X509v3CertificateBuilder
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import java.math.BigInteger
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.cert.X509Certificate
import java.time.Instant
import java.util.Base64
import java.util.Date

/** A certificate with the key pair behind it. */
internal class TestCertificate(
    val certificate: X509Certificate,
    val keys: KeyPair,
) {
    /** The base64 DER of an `x5chain` entry. */
    val encoded: String get() = Base64.getEncoder().encodeToString(certificate.encoded)
}

/** Certificates generated at each run: nothing is stored in the repository. */
internal object TestPki {
    private var serial = 1L

    /** A P-256 key pair, or an RSA one of [rsaBits] when [algorithm] is RSA. */
    fun keyPair(
        algorithm: String = "EC",
        rsaBits: Int = 2048,
    ): KeyPair =
        KeyPairGenerator
            .getInstance(algorithm)
            .apply { initialize(if (algorithm == "RSA") rsaBits else 256) }
            .generateKeyPair()

    /**
     * A certificate for [name] valid from [notBefore] to [notAfter], signed by [issuer] (or by
     * itself when null). [ca] marks it as a CA certificate able to sign others. [keys] lets two
     * certificates share a key pair, as a CA renewed with the same key does. [subject] is the
     * distinguished name, which [name] alone makes a common name. [pathLength] limits the CAs
     * below a CA certificate. [permittedSubtree], a directory name, makes a critical
     * NameConstraints extension that permits only that subtree; [malformedNameConstraints]
     * puts one that is not a NameConstraints at all. [signatureAlgorithm] is the one the
     * certificate is signed with, SHA-256 with the signer's key unless told otherwise.
     * [subjectKeyId] and [authorityKeyId] make the two key identifier extensions, and
     * [criticalUsage] a critical extended key usage of that purpose alone.
     */
    @Suppress("LongParameterList") // test factory: every parameter is an independent, defaulted axis
    fun certificate(
        name: String,
        issuer: TestCertificate? = null,
        ca: Boolean = true,
        notBefore: Instant = Instant.parse("2026-01-01T00:00:00Z"),
        notAfter: Instant = Instant.parse("2030-01-01T00:00:00Z"),
        keys: KeyPair = keyPair(),
        subject: String = "CN=$name",
        pathLength: Int? = null,
        permittedSubtree: String? = null,
        malformedNameConstraints: Boolean = false,
        signatureAlgorithm: String? = null,
        subjectKeyId: ByteArray? = null,
        authorityKeyId: AuthorityKeyIdentifier? = null,
        criticalUsage: KeyPurposeId? = null,
    ): TestCertificate {
        val subjectName = X500Name(subject)
        val signer = issuer?.keys ?: keys
        val builder =
            JcaX509v3CertificateBuilder(
                issuer?.let { X500Name.getInstance(it.certificate.subjectX500Principal.encoded) } ?: subjectName,
                BigInteger.valueOf(serial++),
                Date.from(notBefore),
                Date.from(notAfter),
                subjectName,
                keys.public,
            )
        val constraints = if (ca && pathLength != null) BasicConstraints(pathLength) else BasicConstraints(ca)
        builder.addExtension(Extension.basicConstraints, true, constraints)
        if (permittedSubtree != null) {
            val subtree = GeneralSubtree(GeneralName(GeneralName.directoryName, X500Name(permittedSubtree)))
            builder.addExtension(Extension.nameConstraints, true, NameConstraints(arrayOf(subtree), null))
        }
        if (malformedNameConstraints) builder.addExtension(Extension.nameConstraints, false, DERNull.INSTANCE)
        builder.addIdentifiers(subjectKeyId, authorityKeyId, criticalUsage)
        val usage = if (ca) KeyUsage.keyCertSign else KeyUsage.digitalSignature
        builder.addExtension(Extension.keyUsage, true, KeyUsage(usage))
        val algorithm =
            signatureAlgorithm ?: if (signer.private.algorithm == "RSA") "SHA256withRSA" else "SHA256withECDSA"
        val contentSigner = JcaContentSignerBuilder(algorithm)
        // The JDK has no name for RSASSA-PSS by hash: Bouncy Castle signs those.
        if (algorithm.endsWith("MGF1")) contentSigner.setProvider(BouncyCastleProvider())
        val holder = builder.build(contentSigner.build(signer.private))
        return TestCertificate(JcaX509CertificateConverter().getCertificate(holder), keys)
    }

    private fun X509v3CertificateBuilder.addIdentifiers(
        subjectKeyId: ByteArray?,
        authorityKeyId: AuthorityKeyIdentifier?,
        criticalUsage: KeyPurposeId?,
    ) {
        subjectKeyId?.let { addExtension(Extension.subjectKeyIdentifier, false, SubjectKeyIdentifier(it)) }
        authorityKeyId?.let { addExtension(Extension.authorityKeyIdentifier, false, it) }
        criticalUsage?.let { addExtension(Extension.extendedKeyUsage, true, ExtendedKeyUsage(it)) }
    }
}
