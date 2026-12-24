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
package dev.zilath.verifier.openid4vp

import com.nimbusds.jose.JOSEObjectType
import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.JWSHeader
import com.nimbusds.jose.JWSObject
import com.nimbusds.jose.Payload
import com.nimbusds.jose.crypto.ECDSASigner
import com.nimbusds.jose.jwk.Curve
import com.nimbusds.jose.jwk.ECKey
import com.nimbusds.jose.jwk.gen.ECKeyGenerator
import com.nimbusds.jwt.SignedJWT
import dev.zilath.verifier.core.CredentialStatus
import dev.zilath.verifier.core.SdJwtVcCredentialVerifier
import dev.zilath.verifier.core.StatusChecker
import dev.zilath.verifier.core.TrustDecision
import dev.zilath.verifier.core.TrustEvaluator
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.time.temporal.ChronoUnit

/** What the library reports once, and the dates it reads from a statement or a certificate. */
class ConfigurationWarningsTest {
    private val now = Instant.now().truncatedTo(ChronoUnit.SECONDS)
    private val clock = Clock.fixed(now, java.time.ZoneOffset.UTC)
    private val signingKey = ECKeyGenerator(Curve.P_256).keyID("rp-sign").generate()

    private fun federation(
        entityId: String = "https://rp.example",
        source: TrustMarkSource? = null,
        chainSource: TrustChainSource? = null,
    ) = RpFederationConfig(
        entityId = entityId,
        federationKey = ECKeyGenerator(Curve.P_256).keyID("rp-fed").generate(),
        authorityHints = listOf("https://ta.example"),
        organizationName = "Teatro di Prova",
        contacts = listOf("biglietteria@teatro.example"),
        trustMarkSource = source,
        trustChainSource = chainSource,
    )

    private fun config(
        federation: RpFederationConfig? = null,
        key: ECKey = signingKey,
        clientId: String = "https://rp.example",
    ) = RelyingPartyConfiguration(
        clientId = clientId,
        endpoints = RpEndpoints("https://rp.example/openid4vp/request", "https://rp.example/openid4vp/response"),
        keys = RpKeys(key),
        trustEvaluator = TrustEvaluator { TrustDecision.Untrusted("unused") },
        statusChecker = StatusChecker { _, _ -> CredentialStatus.UNKNOWN },
        federation = federation,
    )

    /** Signed over the payload as written: Nimbus's claims builder would rewrite a date. */
    private fun signed(
        type: String,
        claims: Map<String, Any>,
    ): String =
        JWSObject(
            JWSHeader
                .Builder(JWSAlgorithm.ES256)
                .keyID("issuer")
                .type(JOSEObjectType(type))
                .build(),
            Payload(claims),
        ).apply { sign(ECDSASigner(ECKeyGenerator(Curve.P_256).generate())) }.serialize()

    private fun mark(
        type: String,
        expiresAt: Any = now.plus(Duration.ofDays(1)).epochSecond,
        issuedAt: Any = now.epochSecond,
    ) = RpTrustMark(
        type,
        signed(
            "trust-mark+jwt",
            mapOf(
                "iss" to "https://ta.example",
                "sub" to "https://rp.example",
                "trust_mark_type" to type,
                "iat" to issuedAt,
                "exp" to expiresAt,
            ),
        ),
    )

    private fun publishedMarks(federation: RpFederationConfig): List<Any> =
        SignedJWT
            .parse(RpEntityConfiguration.build(config(federation), federation, clock))
            .jwtClaimsSet
            .getListClaim("trust_marks")
            .orEmpty()

    @Test
    fun `several unusable trust marks are reported together, once until they change`() {
        val first = mark("https://ta.example/first", expiresAt = now.epochSecond - 1)
        val second = mark("https://ta.example/second", expiresAt = now.epochSecond - 1)
        val third = mark("https://ta.example/third", expiresAt = now.epochSecond - 1)
        var marks = listOf(first, second)
        val federation = federation(source = { marks })
        val unchanged =
            warningsDuring {
                repeat(2) { publishedMarks(federation) }
                marks = listOf(second, first)
                publishedMarks(federation)
            }
        assertThat(unchanged).singleElement().asString().contains("ta.example/first", "ta.example/second")
        val changed =
            warningsDuring {
                marks = listOf(first, third)
                repeat(2) { publishedMarks(federation) }
            }
        assertThat(changed).singleElement().asString().contains("ta.example/third")
    }

    /**
     * A number of seconds that Nimbus's `Date` getters read as [instant]: they multiply by
     * 1000 in a `long`, and 2^61 times 1000 wraps to nothing.
     */
    private fun wrappingTo(instant: Instant): Long = instant.epochSecond + (1L shl 61)

    @Test
    fun `a trust mark with a date no JWT can mean is not read as the instant it wraps to`() {
        val wrapped = wrappingTo(now.plus(Duration.ofDays(1)))
        val exp = mark("https://ta.example/wrapped-exp", expiresAt = wrapped)
        assertThat(
            SignedJWT
                .parse(exp.jwt)
                .jwtClaimsSet.expirationTime
                .toInstant(),
        ).isAfter(now)
        val iat = mark("https://ta.example/wrapped-iat", issuedAt = wrappingTo(now))
        for (refused in listOf(exp, iat)) {
            assertThat(publishedMarks(federation(source = { listOf(refused) }))).describedAs(refused.type).isEmpty()
        }
        // A fraction of a second is a NumericDate too.
        val fractional = mark("https://ta.example/fraction", expiresAt = now.epochSecond + 3600.5)
        assertThat(publishedMarks(federation(source = { listOf(fractional) }))).hasSize(1)
    }

    private fun chain(
        expiresAt: Any,
        entityId: String = "https://rp.example",
    ): List<String> =
        listOf(
            signed(
                RpEntityConfiguration.ENTITY_STATEMENT_TYP,
                mapOf("iss" to entityId, "sub" to entityId, "exp" to expiresAt),
            ),
        )

    @Test
    fun `an unusable trust chain is reported once for each relying party, and again when it comes back`() {
        // Entity ids of their own: what was last logged is remembered for the whole process.
        val broken = federation("https://chain-down.example", chainSource = { error("down") })
        var current = emptyList<String>()
        val recovering = federation("https://chain-recovers.example", chainSource = { current })
        val expired = chain(now.epochSecond - 1, recovering.entityId)
        val good = chain(now.plus(Duration.ofDays(1)).epochSecond, recovering.entityId)
        val warnings =
            warningsDuring {
                for (chain in listOf(expired, expired, good, expired)) {
                    current = chain
                    assertThat(trustChainHeaderFor(recovering, now)).isEqualTo(chain.takeIf { it == good })
                    assertThat(trustChainHeaderFor(broken, now)).isNull()
                }
            }
        assertThat(warnings.filter { "has expired" in it }).hasSize(2)
        assertThat(warnings.filter { "source failed" in it }).hasSize(1)
    }

    private fun trustChainHeader(chain: List<String>): Any? {
        val flow =
            OpenId4VpVerificationFlow.withInMemoryStore(
                config(federation(chainSource = { chain })),
                SdJwtVcCredentialVerifier(),
                clock,
            )
        return flow.use {
            val started = it.start(PresentationRequest.forTestPid("urn:zilath:test:entitlement"))
            SignedJWT.parse(it.requestJwtFor(started.id)).header.getCustomParam("trust_chain")
        }
    }

    @Test
    fun `a trust chain with an exp no JWT can mean is left out`() {
        assertThat(trustChainHeader(chain(wrappingTo(now.plus(Duration.ofDays(1)))))).isNull()
        val sound = chain(now.epochSecond + 3600)
        assertThat(trustChainHeader(sound)).isEqualTo(sound)
    }

    private fun warningsForCertificate(
        notBefore: Instant,
        notAfter: Instant,
    ): List<String> {
        val key = withSelfSignedCertificate(signingKey, notBefore, notAfter)
        val flow =
            OpenId4VpVerificationFlow.withInMemoryStore(
                config(key = key, clientId = x509HashClientIdOf(key)),
                SdJwtVcCredentialVerifier(),
                clock,
            )
        return warningsDuring {
            flow.use {
                repeat(2) { _ ->
                    val started = it.start(PresentationRequest.forTestPid("urn:zilath:test:entitlement"))
                    val header = SignedJWT.parse(it.requestJwtFor(started.id)).header
                    assertThat(header.x509CertChain).isEqualTo(key.x509CertChain)
                }
            }
        }
    }

    @Test
    fun `an expired or not yet valid leaf certificate is reported once, and still sent`() {
        val day = Duration.ofDays(1)
        assertThat(warningsForCertificate(now.minus(day.multipliedBy(2)), now.minus(day)))
            .singleElement()
            .asString()
            .contains("certificate")
        assertThat(warningsForCertificate(now.plus(day), now.plus(day.multipliedBy(2)))).hasSize(1)
        assertThat(warningsForCertificate(now.minus(day), now.plus(day))).isEmpty()
    }
}
