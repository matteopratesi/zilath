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

import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.KeyUsage
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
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

    fun keyPair(): KeyPair =
        KeyPairGenerator
            .getInstance("EC")
            .apply { initialize(256) }
            .generateKeyPair()

    /**
     * A certificate for [name] valid from [notBefore] to [notAfter], signed by [issuer] (or by
     * itself when null). [ca] marks it as a CA certificate able to sign others. [keys] lets two
     * certificates share a key pair, as a CA renewed with the same key does.
     */
    @Suppress("LongParameterList") // test factory: every parameter is an independent, defaulted axis
    fun certificate(
        name: String,
        issuer: TestCertificate? = null,
        ca: Boolean = true,
        notBefore: Instant = Instant.parse("2026-01-01T00:00:00Z"),
        notAfter: Instant = Instant.parse("2030-01-01T00:00:00Z"),
        keys: KeyPair = keyPair(),
    ): TestCertificate {
        val subject = X500Name("CN=$name")
        val signer = issuer?.keys ?: keys
        val builder =
            JcaX509v3CertificateBuilder(
                issuer?.let { X500Name(it.certificate.subjectX500Principal.name) } ?: subject,
                BigInteger.valueOf(serial++),
                Date.from(notBefore),
                Date.from(notAfter),
                subject,
                keys.public,
            )
        builder.addExtension(Extension.basicConstraints, true, BasicConstraints(ca))
        val usage = if (ca) KeyUsage.keyCertSign else KeyUsage.digitalSignature
        builder.addExtension(Extension.keyUsage, true, KeyUsage(usage))
        val holder = builder.build(JcaContentSignerBuilder("SHA256withECDSA").build(signer.private))
        return TestCertificate(JcaX509CertificateConverter().getCertificate(holder), keys)
    }
}
