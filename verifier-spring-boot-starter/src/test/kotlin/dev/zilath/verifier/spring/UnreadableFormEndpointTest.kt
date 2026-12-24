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
package dev.zilath.verifier.spring

import ch.qos.logback.classic.Logger
import ch.qos.logback.classic.spi.ILoggingEvent
import ch.qos.logback.classic.spi.ThrowableProxyUtil
import ch.qos.logback.core.read.ListAppender
import com.nimbusds.jose.jwk.Curve
import com.nimbusds.jose.jwk.gen.ECKeyGenerator
import com.nimbusds.jwt.SignedJWT
import dev.zilath.verifier.core.CredentialStatus
import dev.zilath.verifier.core.StatusChecker
import dev.zilath.verifier.core.TrustDecision
import dev.zilath.verifier.core.TrustEvaluator
import dev.zilath.verifier.openid4vp.FlowOutcome
import dev.zilath.verifier.openid4vp.PresentationRequest
import dev.zilath.verifier.openid4vp.VerificationFlow
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test
import org.slf4j.LoggerFactory
import org.springframework.beans.factory.annotation.Autowired
import org.springframework.boot.autoconfigure.EnableAutoConfiguration
import org.springframework.boot.test.context.SpringBootTest
import org.springframework.boot.test.web.server.LocalServerPort
import org.springframework.context.annotation.Bean
import org.springframework.context.annotation.Configuration
import org.springframework.test.context.DynamicPropertyRegistry
import org.springframework.test.context.DynamicPropertySource
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse

/**
 * The two POST endpoints on the embedded container, which is what decodes a form: MockMvc is
 * handed the parameters already decoded.
 */
@SpringBootTest(
    classes = [UnreadableFormEndpointTest.TestApp::class],
    webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
)
class UnreadableFormEndpointTest {
    // Auto-configuration only, no component scan: see StarterSmokeTest.
    @Configuration(proxyBeanMethods = false)
    @EnableAutoConfiguration
    class TestApp {
        @Bean
        fun trustEvaluator(): TrustEvaluator = TrustEvaluator { TrustDecision.Untrusted("unreadable form test") }

        @Bean
        fun statusChecker(): StatusChecker = StatusChecker { _, _ -> CredentialStatus.UNKNOWN }
    }

    companion object {
        private val signingKey = ECKeyGenerator(Curve.P_256).keyID("rp-sign").generate()

        @JvmStatic
        @DynamicPropertySource
        fun rpProperties(registry: DynamicPropertyRegistry) {
            registry.add("zilath.openid4vp.client-id") { "https://rp.example" }
            registry.add("zilath.openid4vp.request-uri-base") { "https://rp.example/openid4vp/request" }
            registry.add("zilath.openid4vp.response-uri-base") { "https://rp.example/openid4vp/response" }
            registry.add("zilath.openid4vp.request-signing-key-jwk") { signingKey.toJSONString() }
        }

        /** A broken percent escape, then a line break both encoded and as it is. */
        private const val UNREADABLE = "%zz%0D%0A\r\nforged-log-line-9c41"
    }

    @LocalServerPort
    var port = 0

    @Autowired
    lateinit var flow: VerificationFlow

    private val http = HttpClient.newHttpClient()
    private val unreadableBody =
        """{"error":"invalid_request","error_description":"the request parameters cannot be read"}"""

    @Test
    fun `a form the container cannot decode gets 400 and nothing of it reaches the log`() {
        val requests =
            listOf(
                "response" to "response=$UNREADABLE",
                "request" to "wallet_nonce=$UNREADABLE",
                "request" to "$UNREADABLE=x",
            )
        val logged =
            capturingAllLogs {
                for ((endpoint, body) in requests) {
                    val answer = post("/openid4vp/$endpoint/ghost", body)
                    assertThat(answer.statusCode()).isEqualTo(400)
                    assertThat(answer.headers().firstValue("Cache-Control")).hasValue("no-store")
                    assertThat(answer.body()).isEqualTo(unreadableBody)
                }
            }
        assertThat(logged.map(::textOf)).noneMatch { "forged-log-line-9c41" in it }
        assertThat(logged.map { it.formattedMessage })
            .filteredOn { it.startsWith("wallet request whose parameters cannot be read") }
            .hasSize(requests.size)
    }

    @Test
    fun `a well-formed form is read as it was, repeated parameters included`() {
        val started = flow.start(PresentationRequest.forTestPid("urn:zilath:test:entitlement"))
        val requested = post("/openid4vp/request/${started.id.value}", "wallet_nonce=a%20b&wallet_nonce=c")
        assertThat(requested.statusCode()).isEqualTo(200)
        assertThat(SignedJWT.parse(requested.body()).jwtClaimsSet.getStringClaim("wallet_nonce")).isEqualTo("a b,c")
        assertThat(post("/openid4vp/request/${started.id.value}", "").statusCode()).isEqualTo(200)

        // The first value of a repeated parameter is the one taken.
        val answered = post("/openid4vp/response/${started.id.value}", "error=access_denied&error=%21")
        assertThat(answered.statusCode()).isEqualTo(200)
        assertThat(flow.awaitOutcome(started.id, started.pollToken))
            .isEqualTo(FlowOutcome.WalletErrorAcknowledged("access_denied"))
    }

    private fun post(
        path: String,
        body: String,
    ): HttpResponse<String> =
        http.send(
            HttpRequest
                .newBuilder(URI("http://127.0.0.1:$port$path"))
                .header("Content-Type", "application/x-www-form-urlencoded")
                .POST(HttpRequest.BodyPublishers.ofString(body))
                .build(),
            HttpResponse.BodyHandlers.ofString(),
        )

    /** Everything logged while [action] runs, by the application and by the container. */
    private fun capturingAllLogs(action: () -> Unit): List<ILoggingEvent> {
        val root = LoggerFactory.getLogger(org.slf4j.Logger.ROOT_LOGGER_NAME) as Logger
        val appender = ListAppender<ILoggingEvent>().apply { start() }
        root.addAppender(appender)
        try {
            action()
        } finally {
            root.detachAppender(appender)
        }
        return appender.list
    }

    private fun textOf(event: ILoggingEvent): String =
        event.formattedMessage + event.throwableProxy?.let(ThrowableProxyUtil::asString).orEmpty()
}
