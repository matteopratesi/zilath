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
import dev.zilath.verifier.core.CredentialFormat
import dev.zilath.verifier.core.IssuerTrustInput
import dev.zilath.verifier.core.TrustDecision
import dev.zilath.verifier.mdoc.MdocFixtures.resource
import org.assertj.core.api.Assertions.assertThat
import org.assertj.core.api.Assertions.assertThatThrownBy
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.AuthorityKeyIdentifier
import org.bouncycastle.asn1.x509.GeneralName
import org.bouncycastle.asn1.x509.GeneralNames
import org.bouncycastle.asn1.x509.KeyPurposeId
import org.junit.jupiter.api.Test
import java.math.BigInteger
import java.security.Principal
import java.security.PublicKey
import java.security.cert.X509Certificate
import java.security.interfaces.ECPublicKey
import java.time.Clock
import java.time.Instant
import java.time.ZoneId
import java.time.ZoneOffset
import java.util.Base64
import java.util.Date
import javax.security.auth.x500.X500Principal

/**
 * [X509TrustEvaluator] and [X509TrustAnchor]: the trust rule of the AltID guide, Appendix G,
 * 11.2, over chains generated at each run, and over the certificate of Table 13.
 */
class X509TrustEvaluatorTest {
    private val now = Instant.parse("2026-12-18T12:00:00Z")
    private val clock = Clock.fixed(now, ZoneOffset.UTC)

    private val root = TestPki.certificate("Root")
    private val intermediate = TestPki.certificate("Intermediate", issuer = root)
    private val signer = TestPki.certificate("Signer", issuer = intermediate, ca = false)

    private fun evaluator(
        vararg anchors: TestCertificate,
        docTypes: Set<String>? = null,
        at: Instant = now,
    ) = X509TrustEvaluator(
        anchors.map { X509TrustAnchor(it.certificate, docTypes) },
        Clock.fixed(at, ZoneOffset.UTC),
    )

    private fun input(chain: List<String>) = IssuerTrustInput(null, null, chain, format = CredentialFormat.MDOC)

    private fun input(vararg chain: TestCertificate) = input(chain.map { it.encoded })

    private fun trusted(decision: TrustDecision) = decision as TrustDecision.Trusted

    private fun untrusted(decision: TrustDecision) = (decision as TrustDecision.Untrusted).reason

    private fun assertTrusted(decision: TrustDecision) =
        assertThat(decision).isInstanceOf(TrustDecision.Trusted::class.java)

    private fun assertUntrusted(decision: TrustDecision) =
        assertThat(decision).isInstanceOf(TrustDecision.Untrusted::class.java)

    /** The key material alone, as the evaluator builds it: no certificate-derived members. */
    private fun keyOf(certificate: TestCertificate) =
        ECKey.Builder(Curve.P_256, certificate.certificate.publicKey as ECPublicKey).build()

    @Test
    fun `a signer in the list is trusted`() {
        val decision = trusted(evaluator(signer).evaluate(input(signer)))
        assertThat(decision.issuerKeys).containsExactly(keyOf(signer))
        assertThat(decision.credentialTypes).isNull()
    }

    @Test
    fun `a chain that ends at a root in the list is trusted by path validation`() {
        // The root is left out of the chain, as issuers usually send it.
        val decision = trusted(evaluator(root).evaluate(input(signer, intermediate)))
        assertThat(decision.issuerKeys).containsExactly(keyOf(signer))
    }

    @Test
    fun `a chain that carries the root, which is in the list, is trusted`() {
        assertTrusted(evaluator(root).evaluate(input(signer, intermediate, root)))
    }

    @Test
    fun `an intermediate in the list is trusted, and what lies above it is not examined`() {
        // The chain goes on to a root the list does not hold and that is expired: it is not looked at.
        val oldRoot = TestPki.certificate("Old root", notAfter = Instant.parse("2026-02-01T00:00:00Z"))
        val below = TestPki.certificate("Below", issuer = oldRoot)
        val leaf = TestPki.certificate("Leaf", issuer = below, ca = false)
        assertTrusted(evaluator(below).evaluate(input(leaf, below, oldRoot)))
    }

    @Test
    fun `a chain with a broken link below the anchor is untrusted`() {
        val stranger = TestPki.certificate("Stranger")
        val unrelated = TestPki.certificate("Unrelated leaf", issuer = stranger, ca = false)
        // signer, then a certificate that did not issue it, then the anchor: the path is not valid.
        assertThat(untrusted(evaluator(root).evaluate(input(signer, unrelated, root)))).isNotNull()
        assertUntrusted(evaluator(intermediate).evaluate(input(unrelated, intermediate)))
    }

    @Test
    fun `a chain that does not reach the list is untrusted`() {
        val otherRoot = TestPki.certificate("Other root")
        val decision = evaluator(otherRoot).evaluate(input(signer, intermediate))
        assertThat(untrusted(decision)).isEqualTo("the issuer certificate chain is not trusted")
        assertUntrusted(evaluator(otherRoot).evaluate(input(signer)))
    }

    @Test
    fun `an intermediate that is not a CA does not vouch for the certificate below it`() {
        val notCa = TestPki.certificate("Not a CA", issuer = root, ca = false)
        val below = TestPki.certificate("Below", issuer = notCa, ca = false)
        assertUntrusted(evaluator(root).evaluate(input(below, notCa)))
    }

    @Test
    fun `a pinned signer that is not a CA vouches for itself and for nothing its key signed`() {
        val pinned = TestPki.certificate("Pinned signer", ca = false)
        val below = TestPki.certificate("Below", issuer = pinned, ca = false)
        assertTrusted(evaluator(pinned).evaluate(input(pinned)))
        assertUntrusted(evaluator(pinned).evaluate(input(below)))
        assertUntrusted(evaluator(pinned).evaluate(input(below, pinned)))
    }

    @Test
    fun `an anchor that has expired is untrusted, though the JDK would not say so`() {
        val expiredRoot = TestPki.certificate("Expired root", notAfter = Instant.parse("2026-06-01T00:00:00Z"))
        val leaf = TestPki.certificate("Leaf", issuer = expiredRoot, ca = false)
        // The leaf outlives its root, so the path is valid in itself: only the anchor's dates say no.
        assertUntrusted(evaluator(expiredRoot).evaluate(input(leaf)))
        // The same certificate was fine while it was valid.
        val before = Instant.parse("2026-03-01T00:00:00Z")
        assertTrusted(evaluator(expiredRoot, at = before).evaluate(input(leaf)))
        // A pinned signer is an anchor too.
        assertUntrusted(evaluator(expiredRoot, at = now).evaluate(input(expiredRoot)))
    }

    @Test
    fun `an expired CA beside a valid one with the same name and key does not hide the valid one`() {
        val keys = TestPki.keyPair()
        val expired =
            TestPki.certificate(
                "Renewed root",
                keys = keys,
                notBefore = Instant.parse("2025-01-01T00:00:00Z"),
                notAfter = Instant.parse("2026-06-01T00:00:00Z"),
            )
        val valid = TestPki.certificate("Renewed root", keys = keys)
        val intermediateOfBoth = TestPki.certificate("Renewed intermediate", issuer = valid)
        val signerOfBoth = TestPki.certificate("Renewed signer", issuer = intermediateOfBoth, ca = false)
        val asAnchors =
            listOf(
                X509TrustAnchor(expired.certificate, setOf("renewed.doctype")),
                X509TrustAnchor(valid.certificate, setOf("renewed.doctype")),
            )
        for (anchors in listOf(asAnchors, asAnchors.reversed())) {
            val decision = trusted(X509TrustEvaluator(anchors, clock).evaluate(input(signerOfBoth, intermediateOfBoth)))
            assertThat(decision.credentialTypes).containsExactly("renewed.doctype")
        }
    }

    @Test
    fun `a chain that carries the expired copy of a CA renewed with the same key is trusted by the renewed one`() {
        val keys = TestPki.keyPair()
        val old =
            TestPki.certificate(
                "Renewed root",
                keys = keys,
                notBefore = Instant.parse("2025-01-01T00:00:00Z"),
                notAfter = Instant.parse("2026-06-01T00:00:00Z"),
            )
        val renewed = TestPki.certificate("Renewed root", keys = keys)
        val signerOfBoth = TestPki.certificate("Renewed signer", issuer = renewed, ca = false)
        val both =
            listOf(
                X509TrustAnchor(old.certificate, setOf("renewed.doctype")),
                X509TrustAnchor(renewed.certificate, setOf("renewed.doctype")),
            )
        for (anchors in listOf(both, both.reversed(), listOf(both.last()))) {
            val decision = trusted(X509TrustEvaluator(anchors, clock).evaluate(input(signerOfBoth, old)))
            assertThat(decision.credentialTypes).containsExactly("renewed.doctype")
            assertThat(decision.issuerKeys).containsExactly(keyOf(signerOfBoth))
        }
    }

    @Test
    fun `a CA of the chain stands for an anchor only with both its name and its key`() {
        val sameName = TestPki.certificate("Root")
        val belowSameName = TestPki.certificate("Below same name", issuer = sameName, ca = false)
        assertUntrusted(evaluator(root).evaluate(input(belowSameName, sameName)))
        val sameKey = TestPki.certificate("Other root", keys = root.keys)
        val belowSameKey = TestPki.certificate("Below same key", issuer = sameKey, ca = false)
        assertUntrusted(evaluator(root).evaluate(input(belowSameKey, sameKey)))
    }

    @Test
    fun `a certificate with the name and key of a CA anchor stands for it only as a CA above the signer`() {
        val other = TestPki.certificate("Other CA")
        // The name and key of Root, but not a CA, long expired, and signed by another key.
        val copy =
            TestPki.certificate(
                "Root",
                issuer = other,
                ca = false,
                notBefore = Instant.parse("2019-01-01T00:00:00Z"),
                notAfter = Instant.parse("2020-01-01T00:00:00Z"),
                keys = root.keys,
            )
        // As the signer it would be trusted with Root's key and none of its own fields examined.
        assertUntrusted(evaluator(root, other).evaluate(input(copy)))
        // Above the signer it is not a CA, so it stands for nothing.
        val signedByRoot = TestPki.certificate("Signed by root", issuer = root, ca = false)
        assertUntrusted(evaluator(root, other).evaluate(input(signedByRoot, copy)))
    }

    @Test
    fun `a pinned signer that is not a CA vouches for nothing through a CA with its name and key`() {
        val pinned = TestPki.certificate("Pinned", ca = false)
        val copy = TestPki.certificate("Pinned", keys = pinned.keys)
        val below = TestPki.certificate("Below the copy", issuer = copy, ca = false)
        assertUntrusted(evaluator(pinned).evaluate(input(below, copy)))
    }

    @Test
    fun `anchors with the same name and key but different doc types are refused`() {
        val keys = TestPki.keyPair()
        val first = TestPki.certificate("Renewed root", keys = keys)
        val second = TestPki.certificate("Renewed root", keys = keys)
        val message = "anchors with the same name and key must have the same doc types"
        val differing =
            listOf(setOf("a") to setOf("b"), setOf("a") to emptySet(), setOf("a") to null, null to setOf("a"))
        for ((one, other) in differing) {
            val anchors = listOf(X509TrustAnchor(first.certificate, one), X509TrustAnchor(second.certificate, other))
            for (order in listOf(anchors, anchors.reversed())) {
                assertThatThrownBy { X509TrustEvaluator(order, clock) }
                    .isInstanceOf(IllegalArgumentException::class.java)
                    .hasMessage(message)
            }
        }
    }

    @Test
    fun `anchors with the same name and key and the same doc types are accepted`() {
        val keys = TestPki.keyPair()
        val first = TestPki.certificate("Renewed root", keys = keys)
        val second = TestPki.certificate("Renewed root", keys = keys)
        for (types in listOf(setOf("a"), null, emptySet())) {
            val anchors = listOf(X509TrustAnchor(first.certificate, types), X509TrustAnchor(second.certificate, types))
            assertThat(X509TrustEvaluator(anchors, clock)).isNotNull()
        }
    }

    @Test
    fun `anchors that differ in name or in key may have different doc types`() {
        val sameKeyOtherName = TestPki.certificate("Other name", keys = root.keys)
        val sameNameOtherKey = TestPki.certificate("Root")
        val anchors =
            listOf(
                X509TrustAnchor(root.certificate, setOf("a")),
                X509TrustAnchor(sameKeyOtherName.certificate, setOf("b")),
                X509TrustAnchor(sameNameOtherKey.certificate, null),
            )
        assertThat(X509TrustEvaluator(anchors, clock)).isNotNull()
    }

    private val limitedRoot = TestPki.certificate("Limited root", pathLength = 0)
    private val belowLimited = TestPki.certificate("Below limited", issuer = limitedRoot)
    private val signerBelowLimited = TestPki.certificate("Deep signer", issuer = belowLimited, ca = false)

    @Test
    fun `a root with path length 0 vouches for a signer it issued`() {
        val direct = TestPki.certificate("Direct", issuer = limitedRoot, ca = false)
        assertTrusted(evaluator(limitedRoot).evaluate(input(direct)))
        assertTrusted(evaluator(limitedRoot).evaluate(input(direct, limitedRoot)))
    }

    @Test
    fun `a root with path length 0 does not vouch for a CA below it, by path validation`() {
        assertUntrusted(evaluator(limitedRoot).evaluate(input(signerBelowLimited, belowLimited)))
    }

    @Test
    fun `a root with path length 0 does not vouch for a CA below it, when the chain carries the root`() {
        assertUntrusted(evaluator(limitedRoot).evaluate(input(signerBelowLimited, belowLimited, limitedRoot)))
    }

    @Test
    fun `a root with path length 1 vouches for one CA below`() {
        val limited = TestPki.certificate("Limited root", pathLength = 1)
        val ca = TestPki.certificate("Limited intermediate", issuer = limited)
        val below = TestPki.certificate("Below", issuer = ca, ca = false)
        assertTrusted(evaluator(limited).evaluate(input(below, ca)))
        assertTrusted(evaluator(limited).evaluate(input(below, ca, limited)))
    }

    @Test
    fun `when the chain carries a CA that stands for several anchors, each of them is tried`() {
        val keys = TestPki.keyPair()
        val tight = TestPki.certificate("Shared root", keys = keys, pathLength = 0)
        val loose = TestPki.certificate("Shared root", keys = keys, pathLength = 1)
        val older = TestPki.certificate("Shared root", keys = keys, notBefore = Instant.parse("2025-01-01T00:00:00Z"))
        val ca = TestPki.certificate("Shared intermediate", issuer = loose)
        val signer = TestPki.certificate("Shared signer", issuer = ca, ca = false)
        val anchors = listOf(X509TrustAnchor(tight.certificate), X509TrustAnchor(loose.certificate))
        for (order in listOf(anchors, anchors.reversed())) {
            assertTrusted(X509TrustEvaluator(order, clock).evaluate(input(signer, ca, older)))
        }
    }

    @Test
    fun `when the anchor a CA of the chain stands for refuses the path, another root may still validate it`() {
        val keys = TestPki.keyPair()
        // A root on the list that allows no CA below it, and the same name and key certified by
        // another root of the list, which allows one.
        val tight = TestPki.certificate("Cross", keys = keys, pathLength = 0)
        val other = TestPki.certificate("Other root")
        val crossCertificate = TestPki.certificate("Cross", issuer = other, keys = keys)
        val ca = TestPki.certificate("Below cross", issuer = crossCertificate)
        val signer = TestPki.certificate("Cross signer", issuer = ca, ca = false)
        val anchors =
            listOf(
                X509TrustAnchor(tight.certificate, setOf("tight")),
                X509TrustAnchor(other.certificate, setOf("other")),
            )
        val decision = trusted(X509TrustEvaluator(anchors, clock).evaluate(input(signer, ca, crossCertificate)))
        assertThat(decision.credentialTypes).containsExactly("other")
    }

    @Test
    fun `an intermediate anchor with path length 0 vouches for a signer it issued`() {
        val limited = TestPki.certificate("Limited intermediate", issuer = root, pathLength = 0)
        val direct = TestPki.certificate("Direct", issuer = limited, ca = false)
        assertTrusted(evaluator(limited).evaluate(input(direct)))
        assertTrusted(evaluator(limited).evaluate(input(direct, limited, root)))
    }

    private val confined = TestPki.certificate("Confined root", permittedSubtree = "O=Allowed")
    private val inside = TestPki.certificate("Inside", issuer = confined, ca = false, subject = "O=Allowed,CN=Leaf")
    private val outside = TestPki.certificate("Outside", issuer = confined, ca = false, subject = "O=Other,CN=Leaf")

    @Test
    fun `a root that permits one subtree vouches for a name inside it, by path validation`() {
        assertTrusted(evaluator(confined).evaluate(input(inside)))
    }

    @Test
    fun `a root that permits one subtree vouches for a name inside it, when the chain carries the root`() {
        assertTrusted(evaluator(confined).evaluate(input(inside, confined)))
    }

    @Test
    fun `a root that permits one subtree does not vouch for a name outside it, by path validation`() {
        assertUntrusted(evaluator(confined).evaluate(input(outside)))
    }

    @Test
    fun `a root that permits one subtree does not vouch for a name outside it, when the chain carries the root`() {
        assertUntrusted(evaluator(confined).evaluate(input(outside, confined)))
    }

    @Test
    fun `a CA anchor with name constraints that is not self-signed is refused at construction`() {
        val confinedIntermediate =
            TestPki.certificate("Confined intermediate", issuer = root, permittedSubtree = "O=Allowed")
        assertThatThrownBy { X509TrustEvaluator(listOf(X509TrustAnchor(confinedIntermediate.certificate)), clock) }
            .isInstanceOf(IllegalArgumentException::class.java)
    }

    @Test
    fun `an anchor whose name constraints do not parse is refused at construction`() {
        val broken = TestPki.certificate("Broken root", malformedNameConstraints = true)
        assertThatThrownBy { X509TrustEvaluator(listOf(X509TrustAnchor(broken.certificate)), clock) }
            .isInstanceOf(IllegalArgumentException::class.java)
    }

    @Test
    fun `an anchor that is not yet valid is untrusted`() {
        val futureRoot = TestPki.certificate("Future root", notBefore = Instant.parse("2027-01-01T00:00:00Z"))
        val leaf = TestPki.certificate("Leaf", issuer = futureRoot, ca = false)
        assertUntrusted(evaluator(futureRoot).evaluate(input(leaf)))
        assertUntrusted(evaluator(futureRoot).evaluate(input(futureRoot)))
    }

    @Test
    fun `a certificate of the chain that has expired or is not yet valid is untrusted`() {
        val ended = Instant.parse("2026-12-01T00:00:00Z")
        val starts = Instant.parse("2027-01-01T00:00:00Z")
        val expired = TestPki.certificate("Expired", issuer = root, ca = false, notAfter = ended)
        val early = TestPki.certificate("Early", issuer = root, ca = false, notBefore = starts)
        assertUntrusted(evaluator(root).evaluate(input(expired)))
        assertUntrusted(evaluator(root).evaluate(input(early)))
        assertTrusted(evaluator(root).evaluate(input(signer, intermediate)))
    }

    @Test
    fun `the clock decides, not the machine`() {
        val later = Instant.parse("2031-01-01T00:00:00Z")
        assertUntrusted(evaluator(root, at = later).evaluate(input(signer, intermediate)))
    }

    @Test
    fun `an empty chain is untrusted`() {
        val decision = evaluator(root).evaluate(input(emptyList()))
        assertThat(untrusted(decision)).isEqualTo("the issuer sent no certificate chain")
    }

    @Test
    fun `a chain that does not decode is untrusted and never throws`() {
        val evaluator = evaluator(root)
        val garbage =
            listOf(
                listOf("not base64 !!"),
                listOf("AAAA"),
                listOf(""),
                listOf(signer.encoded, "%%%"),
                listOf(signer.encoded.dropLast(8)),
            )
        garbage.forEach { chain ->
            val decision = evaluator.evaluate(input(chain))
            assertThat(untrusted(decision)).isEqualTo("the issuer certificate chain is not trusted")
        }
    }

    @Test
    fun `only an mdoc is answered, before any certificate is read`() {
        val sdJwt = IssuerTrustInput("https://issuer.example", null, listOf(signer.encoded, intermediate.encoded))
        val reason = "the trust list answers for an mdoc only"
        assertThat(untrusted(evaluator(root).evaluate(sdJwt))).isEqualTo(reason)
        val garbage = IssuerTrustInput(null, null, listOf("not base64 !!"))
        assertThat(untrusted(evaluator(root).evaluate(garbage))).isEqualTo(reason)
        assertTrusted(evaluator(root).evaluate(input(signer, intermediate)))
    }

    /** Sequences of indefinite length one inside another, which a parser follows by recursion. */
    private fun nested(depth: Int): String =
        Base64.getEncoder().encodeToString(ByteArray(depth * 2) { if (it % 2 == 0) 0x30 else 0x80.toByte() })

    @Test
    fun `an anchor whose validation fails in any way takes nothing from what another gives`() {
        for (failure in listOf<Throwable>(IllegalStateException(), StackOverflowError())) {
            val broken = BrokenKey(TestPki.certificate("Broken").certificate)
            val evaluator =
                X509TrustEvaluator(listOf(X509TrustAnchor(broken), X509TrustAnchor(root.certificate)), clock)
            broken.failure = failure
            assertTrusted(evaluator.evaluate(input(signer, intermediate)))
        }
    }

    @Test
    fun `an anchor whose key cannot be compared takes nothing from what another gives`() {
        for (failure in listOf<Throwable>(IllegalStateException(), StackOverflowError())) {
            // Of the name of the intermediate, so that its key is read to be compared with it.
            val broken = BrokenKey(TestPki.certificate("Intermediate").certificate)
            val evaluator =
                X509TrustEvaluator(listOf(X509TrustAnchor(signer.certificate), X509TrustAnchor(broken)), clock)
            broken.failure = failure
            assertTrusted(evaluator.evaluate(input(signer, intermediate)))
        }
    }

    @Test
    fun `an entry nested without end is untrusted, and never an error`() {
        val reason = "the issuer certificate chain is not trusted"
        for (chain in listOf(listOf(nested(200_000)), listOf(signer.encoded, nested(200_000)))) {
            assertThat(untrusted(evaluator(root).evaluate(input(chain)))).isEqualTo(reason)
        }
    }

    @Test
    fun `an entry that is not DER is untrusted, as PEM text is`() {
        val pem = "-----BEGIN CERTIFICATE-----\n${signer.encoded}\n-----END CERTIFICATE-----\n"
        val encoded = Base64.getEncoder().encodeToString(pem.toByteArray())
        assertUntrusted(evaluator(signer).evaluate(input(listOf(encoded))))
    }

    @Test
    fun `an evaluation that runs out of stack is untrusted`() {
        val exhausting =
            object : Clock() {
                override fun getZone() = ZoneOffset.UTC

                override fun withZone(zone: ZoneId?) = this

                override fun instant(): Instant = throw StackOverflowError()
            }
        val evaluator = X509TrustEvaluator(listOf(X509TrustAnchor(root.certificate)), exhausting)
        assertThat(untrusted(evaluator.evaluate(input(signer, intermediate))))
            .isEqualTo("the issuer certificate chain is not trusted")
    }

    @Test
    fun `a signer or CA signed with SHA-1 or MD5 is untrusted by path validation`() {
        val rsaRoot = TestPki.certificate("RSA root", keys = TestPki.keyPair("RSA"))
        val weak = listOf("SHA1withRSA", "MD5withRSA", "SHA1withRSAandMGF1")
        for (algorithm in weak) {
            val leaf = TestPki.certificate("Weak", issuer = rsaRoot, ca = false, signatureAlgorithm = algorithm)
            assertThat(evaluator(rsaRoot).evaluate(input(leaf)))
                .`as`(algorithm)
                .isInstanceOf(TrustDecision.Untrusted::class.java)
        }
        val sha1Leaf = TestPki.certificate("Weak EC", issuer = root, ca = false, signatureAlgorithm = "SHA1withECDSA")
        assertUntrusted(evaluator(root).evaluate(input(sha1Leaf)))
        val weakCa = TestPki.certificate("Weak CA", issuer = root, signatureAlgorithm = "SHA1withECDSA")
        val leaf = TestPki.certificate("Below weak CA", issuer = weakCa, ca = false)
        assertUntrusted(evaluator(root).evaluate(input(leaf, weakCa)))
        // Pinned, the certificate is trusted for itself, whatever signed it.
        assertTrusted(evaluator(sha1Leaf).evaluate(input(sha1Leaf)))
    }

    @Test
    fun `the self-signature of an anchor is not held to the signature algorithms`() {
        for (constraint in listOf(null, "O=Allowed")) {
            val old =
                TestPki.certificate("Old root", signatureAlgorithm = "SHA1withECDSA", permittedSubtree = constraint)
            val leaf = TestPki.certificate("Leaf", issuer = old, ca = false, subject = "O=Allowed,CN=Leaf")
            assertTrusted(evaluator(old).evaluate(input(leaf)))
            assertTrusted(evaluator(old).evaluate(input(leaf, old)))
        }
        for (algorithm in listOf("SHA384withRSA", "SHA256withRSAandMGF1")) {
            val rsaRoot = TestPki.certificate("RSA root", keys = TestPki.keyPair("RSA"))
            val leaf = TestPki.certificate("Leaf", issuer = rsaRoot, ca = false, signatureAlgorithm = algorithm)
            assertThat(evaluator(rsaRoot).evaluate(input(leaf)))
                .`as`(algorithm)
                .isInstanceOf(TrustDecision.Trusted::class.java)
        }
    }

    @Test
    fun `an RSA key of less than 2048 bits below the anchor is untrusted`() {
        val short = TestPki.keyPair("RSA", rsaBits = 1024)
        val leaf = TestPki.certificate("Short leaf", issuer = root, ca = false, keys = short)
        assertUntrusted(evaluator(root).evaluate(input(leaf)))
        val shortCa = TestPki.certificate("Short CA", issuer = root, keys = short)
        val below = TestPki.certificate("Below short CA", issuer = shortCa, ca = false)
        assertUntrusted(evaluator(root).evaluate(input(below, shortCa)))
        val long = TestPki.certificate("Long leaf", issuer = root, ca = false, keys = TestPki.keyPair("RSA"))
        assertTrusted(evaluator(root).evaluate(input(long)))
    }

    private fun listed(vararg entries: Pair<TestCertificate, Set<String>?>) =
        entries.map { X509TrustAnchor(it.first.certificate, it.second) }

    /** The types [anchors] give the issuer of [chain], whatever the order they are listed in. */
    private fun typesOf(
        anchors: List<X509TrustAnchor>,
        vararg chain: TestCertificate,
    ): Set<String>? {
        val both = listOf(anchors, anchors.reversed())
        val types = both.map { trusted(X509TrustEvaluator(it, clock).evaluate(input(*chain))).credentialTypes }
        assertThat(types[0]).isEqualTo(types[1])
        return types[0]
    }

    @Test
    fun `the types of every anchor that vouches are added together`() {
        val anchors = listed(intermediate to setOf("a"), root to setOf("b"))
        assertThat(typesOf(anchors, signer, intermediate)).containsExactlyInAnyOrder("a", "b")
        assertThat(typesOf(anchors, signer, intermediate, root)).containsExactlyInAnyOrder("a", "b")
        assertThat(typesOf(listed(intermediate to setOf("a"), root to null), signer, intermediate)).isNull()
        assertThat(typesOf(listed(intermediate to null, root to setOf("b")), signer, intermediate)).isNull()
    }

    @Test
    fun `an entry for a signer whose CA is listed adds trust and takes none away`() {
        val fewer = listed(signer to setOf("a"), intermediate to setOf("b"))
        assertThat(typesOf(fewer, signer, intermediate)).containsExactlyInAnyOrder("a", "b")
        val none = listed(signer to emptySet(), intermediate to setOf("b"))
        assertThat(typesOf(none, signer, intermediate)).containsExactly("b")
        assertThat(typesOf(listed(signer to null, intermediate to setOf("b")), signer, intermediate)).isNull()
    }

    @Test
    fun `an anchor that has expired or does not allow the path adds no types to another's`() {
        val expired = TestPki.certificate("Expired", notAfter = Instant.parse("2026-06-01T00:00:00Z"))
        val limited = listed(limitedRoot to setOf("limited"), belowLimited to setOf("a"), expired to null)
        assertThat(typesOf(limited, signerBelowLimited, belowLimited)).containsExactly("a")
    }

    /** A key identifier, which is only a label, and the form that names a certificate by issuer and serial. */
    private fun akid(
        keyId: ByteArray,
        of: TestCertificate,
    ) = AuthorityKeyIdentifier(
        keyId,
        GeneralNames(GeneralName(X500Name.getInstance(of.certificate.issuerX500Principal.encoded))),
        of.certificate.serialNumber,
    )

    @Test
    fun `a CA renewed with its key is found when the signer names the old certificate by its serial`() {
        val keys = TestPki.keyPair()
        val keyId = byteArrayOf(1)
        val old = TestPki.certificate("Renewed root", keys = keys, subjectKeyId = keyId)
        val renewed = TestPki.certificate("Renewed root", keys = keys, subjectKeyId = keyId)
        val leaf = TestPki.certificate("Leaf", issuer = old, ca = false, authorityKeyId = akid(keyId, old))
        assertTrusted(evaluator(renewed).evaluate(input(leaf)))
        assertTrusted(evaluator(renewed).evaluate(input(leaf, old)))
        assertTrusted(evaluator(old).evaluate(input(leaf)))
    }

    @Test
    fun `a CA renewed with its key is found when its key identifier changed`() {
        val keys = TestPki.keyPair()
        val old = TestPki.certificate("Renewed root", keys = keys, subjectKeyId = byteArrayOf(1))
        val renewed = TestPki.certificate("Renewed root", keys = keys, subjectKeyId = byteArrayOf(2))
        val leaf =
            TestPki.certificate(
                "Leaf",
                issuer = old,
                ca = false,
                authorityKeyId = AuthorityKeyIdentifier(byteArrayOf(1)),
            )
        assertTrusted(evaluator(renewed).evaluate(input(leaf)))
        assertTrusted(evaluator(renewed).evaluate(input(leaf, old)))
        // The name of the anchor is not enough: its key must have signed the certificate.
        val other = TestPki.certificate("Renewed root", subjectKeyId = byteArrayOf(1))
        assertUntrusted(evaluator(other).evaluate(input(leaf)))
    }

    @Test
    fun `the extended key usage is not looked at, even when it is critical and of another purpose`() {
        val web =
            TestPki.certificate("Web", issuer = root, ca = false, criticalUsage = KeyPurposeId.id_kp_serverAuth)
        assertTrusted(evaluator(root).evaluate(input(web)))
    }

    @Test
    fun `an empty list trusts nobody`() {
        val none = X509TrustEvaluator(emptyList(), clock)
        assertUntrusted(none.evaluate(input(signer, intermediate)))
    }

    @Test
    fun `the doc types of the anchor become the credential types`() {
        val types = setOf("eu.europa.ec.av.1")
        assertThat(trusted(evaluator(root, docTypes = types).evaluate(input(signer, intermediate))).credentialTypes)
            .isEqualTo(types)
        assertThat(trusted(evaluator(signer, docTypes = types).evaluate(input(signer))).credentialTypes)
            .isEqualTo(types)
        assertThat(trusted(evaluator(signer, docTypes = emptySet()).evaluate(input(signer))).credentialTypes).isEmpty()
    }

    @Test
    fun `an anchor that does not vouch for the chain adds no types`() {
        val otherRoot = TestPki.certificate("Other root")
        val evaluator =
            X509TrustEvaluator(
                listOf(
                    X509TrustAnchor(otherRoot.certificate, setOf("other.doctype")),
                    X509TrustAnchor(root.certificate, setOf("eu.europa.ec.av.1")),
                ),
                clock,
            )
        assertThat(trusted(evaluator.evaluate(input(signer, intermediate))).credentialTypes)
            .containsExactly("eu.europa.ec.av.1")
    }

    @Test
    fun `the only issuer key is the signer's, so a signature by any other key has none to verify against`() {
        val other = TestPki.certificate("Other signer", issuer = intermediate, ca = false)
        val decision = trusted(evaluator(root).evaluate(input(signer, intermediate)))
        assertThat(decision.issuerKeys).hasSize(1)
        assertThat(decision.issuerKeys).doesNotContain(keyOf(other))
        // The intermediate's key, though it is in the chain and trusted, is not a signing key offered.
        assertThat(decision.issuerKeys).doesNotContain(keyOf(intermediate))
    }

    @Test
    fun `x5chain as a single byte string and as an array both work`() {
        // A bstr carries the signer alone (one entry), an array carries the chain (several).
        assertTrusted(evaluator(signer).evaluate(input(signer)))
        assertTrusted(evaluator(root).evaluate(input(signer, intermediate)))
        // A lone signer whose issuer is the list's root, with the intermediate nowhere, is not trusted.
        assertUntrusted(evaluator(root).evaluate(input(signer)))
    }

    @Test
    fun `the certificate of Table 13 of the AltID guide is trusted inside its validity and only then`() {
        val pem = resource("trust/altid-test-issuer.pem")
        val anchors = X509TrustAnchor.fromPem(pem, setOf("eu.europa.ec.av.1"))
        assertThat(anchors).hasSize(1)
        val body = pem.lines().filterNot { it.startsWith("-----") || it.isBlank() }.joinToString("")
        val chain = input(listOf(body))
        val at = { instant: String -> X509TrustEvaluator(anchors, Clock.fixed(Instant.parse(instant), ZoneOffset.UTC)) }

        val decision = trusted(at("2026-12-18T12:00:00Z").evaluate(chain))
        assertThat(decision.credentialTypes).containsExactly("eu.europa.ec.av.1")
        assertThat(decision.issuerKeys).hasSize(1)
        assertUntrusted(at("2026-06-08T13:27:48Z").evaluate(chain))
        assertUntrusted(at("2029-06-08T13:37:50Z").evaluate(chain))
    }

    @Test
    fun `fromPem reads every certificate of the text, with the same doc types`() {
        val pem = resource("trust/altid-test-issuer.pem")
        val several = X509TrustAnchor.fromPem(pem + "\n" + pem)
        assertThat(several).hasSize(2)
        assertThat(several.map { it.docTypes }).containsOnlyNulls()
    }

    @Test
    fun `fromPem refuses text with no certificate`() {
        assertThatThrownBy { X509TrustAnchor.fromPem("") }.isInstanceOf(IllegalArgumentException::class.java)
        assertThatThrownBy { X509TrustAnchor.fromPem("nothing here") }
            .isInstanceOf(IllegalArgumentException::class.java)
        val broken = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"
        assertThatThrownBy { X509TrustAnchor.fromPem(broken) }.isInstanceOf(IllegalArgumentException::class.java)
    }
}

/** [real], until [failure] is set: from then on its public key cannot be read. */
private class BrokenKey(
    private val real: X509Certificate,
) : X509Certificate() {
    var failure: Throwable? = null

    override fun getPublicKey(): PublicKey = failure?.let { throw it } ?: real.publicKey

    override fun checkValidity() = real.checkValidity()

    override fun checkValidity(date: Date) = real.checkValidity(date)

    override fun getVersion() = real.version

    override fun getSerialNumber(): BigInteger = real.serialNumber

    override fun getIssuerDN(): Principal = real.issuerX500Principal

    override fun getSubjectDN(): Principal = real.subjectX500Principal

    override fun getSubjectX500Principal(): X500Principal = real.subjectX500Principal

    override fun getIssuerX500Principal(): X500Principal = real.issuerX500Principal

    override fun getNotBefore(): Date = real.notBefore

    override fun getNotAfter(): Date = real.notAfter

    override fun getTBSCertificate(): ByteArray = real.tbsCertificate

    override fun getSignature(): ByteArray = real.signature

    override fun getSigAlgName(): String = real.sigAlgName

    override fun getSigAlgOID(): String = real.sigAlgOID

    override fun getSigAlgParams(): ByteArray? = real.sigAlgParams

    override fun getIssuerUniqueID(): BooleanArray? = real.issuerUniqueID

    override fun getSubjectUniqueID(): BooleanArray? = real.subjectUniqueID

    override fun getKeyUsage(): BooleanArray? = real.keyUsage

    override fun getBasicConstraints() = real.basicConstraints

    override fun getEncoded(): ByteArray = real.encoded

    override fun verify(key: PublicKey) = real.verify(key)

    override fun verify(
        key: PublicKey,
        sigProvider: String,
    ) = real.verify(key, sigProvider)

    override fun toString() = real.toString()

    override fun hasUnsupportedCriticalExtension() = real.hasUnsupportedCriticalExtension()

    override fun getCriticalExtensionOIDs(): Set<String>? = real.criticalExtensionOIDs

    override fun getNonCriticalExtensionOIDs(): Set<String>? = real.nonCriticalExtensionOIDs

    override fun getExtensionValue(oid: String): ByteArray? = real.getExtensionValue(oid)
}
