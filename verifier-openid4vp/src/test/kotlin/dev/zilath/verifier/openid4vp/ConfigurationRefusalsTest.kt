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

import com.nimbusds.jose.jwk.Curve
import com.nimbusds.jose.jwk.ECKey
import com.nimbusds.jose.jwk.KeyOperation
import com.nimbusds.jose.jwk.gen.ECKeyGenerator
import com.nimbusds.jwt.SignedJWT
import dev.zilath.verifier.core.CredentialStatus
import dev.zilath.verifier.core.StatusChecker
import dev.zilath.verifier.core.TrustDecision
import dev.zilath.verifier.core.TrustEvaluator
import org.assertj.core.api.Assertions.assertThat
import org.assertj.core.api.Assertions.assertThatCode
import org.assertj.core.api.Assertions.assertThatIllegalArgumentException
import org.junit.jupiter.api.Test
import java.time.Clock
import java.time.Duration

/** What a relying party's configuration refuses when it is built, rather than at every use. */
class ConfigurationRefusalsTest {
    private val endpoints =
        RpEndpoints("https://rp.example/openid4vp/request", "https://rp.example/openid4vp/response")

    private fun key(
        kid: String,
        vararg operations: KeyOperation,
    ): ECKey =
        ECKeyGenerator(Curve.P_256)
            .keyID(kid)
            .apply { if (operations.isNotEmpty()) keyOperations(operations.toSet()) }
            .generate()

    private fun config(
        keys: RpKeys = RpKeys(key("rp-sign")),
        federation: RpFederationConfig? = null,
        clientId: String = "https://rp.example",
    ) = RelyingPartyConfiguration(
        clientId = clientId,
        endpoints = endpoints,
        keys = keys,
        trustEvaluator = TrustEvaluator { TrustDecision.Untrusted("unused") },
        statusChecker = StatusChecker { _, _ -> CredentialStatus.UNKNOWN },
        federation = federation,
    )

    private fun federation(federationKey: ECKey = key("rp-fed")) =
        RpFederationConfig(
            entityId = "https://rp.example",
            federationKey = federationKey,
            authorityHints = listOf("https://ta.example"),
            organizationName = "Teatro di Prova",
            contacts = listOf("biglietteria@teatro.example"),
        )

    @Test
    fun `keys exported with key_ops are published without them`() {
        // As WebCrypto exports them: a signing key says sign, an ECDH key deriveKey and deriveBits.
        val config =
            config(
                RpKeys(
                    key("rp-sign", KeyOperation.SIGN),
                    key("rp-enc", KeyOperation.DERIVE_KEY, KeyOperation.DERIVE_BITS),
                ),
                federation(key("rp-fed", KeyOperation.SIGN)),
            )
        val claims =
            SignedJWT
                .parse(RpEntityConfiguration.build(config, config.federation!!, Clock.systemUTC()))
                .jwtClaimsSet
        val metadata = claims.getJSONObjectClaim("metadata")["openid_credential_verifier"] as Map<*, *>
        val federationKeys = claims.getJSONObjectClaim("jwks")["keys"] as List<*>
        val protocolKeys = (metadata["jwks"] as Map<*, *>)["keys"] as List<*>
        val published = (federationKeys + protocolKeys).map { it as Map<*, *> }
        assertThat(published.map { it["kid"] }).containsExactlyInAnyOrder("rp-fed", "rp-sign", "rp-enc")
        assertThat(published).allSatisfy { jwk -> assertThat(jwk.keys).doesNotContain("key_ops", "d") }
    }

    @Test
    fun `key_ops that contradict a key's purpose are refused`() {
        assertThatIllegalArgumentException()
            .isThrownBy { RpKeys(key("s", KeyOperation.DERIVE_BITS)) }
            .withMessageContaining("requestSigningKey key_ops")
        assertThatIllegalArgumentException()
            .isThrownBy { RpKeys(key("s", KeyOperation.VERIFY)) }
        assertThatIllegalArgumentException()
            .isThrownBy { RpKeys(key("s"), key("e", KeyOperation.SIGN)) }
            .withMessageContaining("responseEncryptionKey key_ops")
        assertThatIllegalArgumentException()
            .isThrownBy { federation(key("f", KeyOperation.DERIVE_KEY)) }
            .withMessageContaining("federationKey key_ops")
        // One of the two key agreement operations is enough.
        assertThatCode { RpKeys(key("s"), key("e", KeyOperation.DERIVE_BITS)) }.doesNotThrowAnyException()
        assertThatCode { RpKeys(key("s"), key("e", KeyOperation.DERIVE_KEY)) }.doesNotThrowAnyException()
        assertThatCode { RpKeys(key("s", KeyOperation.SIGN, KeyOperation.VERIFY)) }.doesNotThrowAnyException()
    }

    @Test
    fun `the entity configuration is not signed with a protocol key`() {
        val config = config(RpKeys(key("rp-sign"), key("rp-enc")))
        for (reused in listOf(config.keys.requestSigningKey, config.keys.responseEncryptionKey!!, key("rp-sign"))) {
            assertThatIllegalArgumentException()
                .describedAs(reused.keyID)
                .isThrownBy { RpEntityConfiguration.build(config, federation(reused), Clock.systemUTC()) }
                .withMessageContaining("distinct")
        }
    }

    @Test
    fun `a blank client id is refused`() {
        for (blank in listOf("", "  ")) {
            assertThatIllegalArgumentException()
                .isThrownBy { config(clientId = blank) }
                .withMessageContaining("clientId")
        }
    }

    @Test
    fun `an endpoint a wallet cannot use is refused`() {
        val refused =
            listOf(
                "",
                "rp.example/openid4vp",
                "/openid4vp/response",
                "http://rp.example/openid4vp",
                "http://localhost.evil/openid4vp",
                "ftp://rp.example/openid4vp",
                "https:///openid4vp",
                "https://user@rp.example/openid4vp",
                "https://rp.example/openid4vp?a=b",
                "https://rp.example/openid4vp#a",
                "https://rp.example/openid4vp/",
                "https://rp.example/",
                "https://rp example/openid4vp",
                "https://rp.example:0/openid4vp",
                "https://rp.example:65536/openid4vp",
                "https://rp.example:99999999999/openid4vp",
                "https://rp.example/a/../openid4vp",
                "https://rp.example/./openid4vp",
                "https://rp.example/openid4vp/..",
                "https://rp.example/%2E%2e/openid4vp",
                "https://rp.example//openid4vp",
                "http://[::2]/openid4vp",
                "HTTP://rp.example/openid4vp",
                "myapp://callback",
                "http://my_app.example/openid4vp",
                "https://user@my_app.example/openid4vp",
                "https://my_app.example:/openid4vp",
                "https://my_app.example:99999/openid4vp",
                "https://my_app.example:port/openid4vp",
                "https://my%5Fapp_.example/openid4vp",
                "https://my_app.example//openid4vp",
                "https://my_app.example/openid4vp?a=b",
            )
        for (url in refused) {
            assertThatIllegalArgumentException().describedAs(url).isThrownBy { endpoints.copy(requestUriBase = url) }
            assertThatIllegalArgumentException().describedAs(url).isThrownBy { endpoints.copy(responseUriBase = url) }
            assertThatIllegalArgumentException()
                .describedAs(url)
                .isThrownBy { endpoints.copy(sameDeviceCallbackBase = url) }
        }
    }

    @Test
    fun `https endpoints and loopback development endpoints are accepted`() {
        val accepted =
            listOf(
                "https://rp.example",
                "https://rp.example:8443/shop/openid4vp/response",
                "https://192.0.2.10/cb",
                "http://localhost:8080/openid4vp/response",
                "http://127.0.0.1/cb",
                "http://[::1]:8080/cb",
                "HTTPS://rp.example/cb",
                "HTTP://LocalHost/cb",
                "https://rp.example:1/cb",
                "https://rp.example:65535/cb",
                "https://rp.example/.well-known/a..b/...",
                "https://my_app.example/cb",
                "https://my_app.example:8443/cb",
            )
        for (url in accepted) {
            assertThatCode { RpEndpoints(url, url, url) }.describedAs(url).doesNotThrowAnyException()
        }
    }

    @Test
    fun `a federation entity id follows the endpoints for scheme, port and loopback, not for the rest`() {
        for (accepted in listOf("HTTPS://rp.example", "http://[::1]:8080", "https://rp.example/a/../b")) {
            assertThatCode { federation().copy(entityId = accepted) }.describedAs(accepted).doesNotThrowAnyException()
        }
        for (refused in listOf("https://rp.example:99999", "https://my_app.example")) {
            assertThatIllegalArgumentException()
                .describedAs(refused)
                .isThrownBy { federation().copy(entityId = refused) }
        }
    }

    @Test
    fun `a statement validity is positive and at most ten years`() {
        for (refused in listOf(Duration.ZERO, Duration.ofDays(3651), Duration.ofSeconds(Long.MAX_VALUE))) {
            assertThatIllegalArgumentException()
                .describedAs(refused.toString())
                .isThrownBy { federation().copy(statementValidity = refused) }
                .withMessageContaining("statementValidity")
        }
        assertThatCode { federation().copy(statementValidity = Duration.ofDays(3650)) }.doesNotThrowAnyException()
    }
}
