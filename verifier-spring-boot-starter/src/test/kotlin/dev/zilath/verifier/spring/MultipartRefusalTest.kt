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

import com.nimbusds.jose.jwk.Curve
import com.nimbusds.jose.jwk.gen.ECKeyGenerator
import dev.zilath.verifier.core.CredentialStatus
import dev.zilath.verifier.core.StatusChecker
import dev.zilath.verifier.core.TrustDecision
import dev.zilath.verifier.core.TrustEvaluator
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test
import org.springframework.boot.autoconfigure.EnableAutoConfiguration
import org.springframework.boot.test.context.SpringBootTest
import org.springframework.boot.test.web.server.LocalServerPort
import org.springframework.boot.web.servlet.FilterRegistrationBean
import org.springframework.context.annotation.Bean
import org.springframework.context.annotation.Configuration
import org.springframework.test.context.DynamicPropertyRegistry
import org.springframework.test.context.DynamicPropertySource
import java.net.Socket
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.nio.file.Files
import java.nio.file.Path

/**
 * A multipart body to the wallet endpoints, on the embedded container behind a context path
 * and a servlet path: it is refused without being read, so nothing of it reaches the disk.
 */
@SpringBootTest(
    classes = [MultipartRefusalTest.TestApp::class],
    webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
    properties = ["server.servlet.context-path=/shop", "spring.mvc.servlet.path=/api"],
)
class MultipartRefusalTest {
    // Auto-configuration only, no component scan: see StarterSmokeTest.
    @Configuration(proxyBeanMethods = false)
    @EnableAutoConfiguration
    class TestApp {
        @Bean
        fun trustEvaluator(): TrustEvaluator = TrustEvaluator { TrustDecision.Untrusted("multipart test") }

        @Bean
        fun statusChecker(): StatusChecker = StatusChecker { _, _ -> CredentialStatus.UNKNOWN }
    }

    companion object {
        private val signingKey = ECKeyGenerator(Curve.P_256).keyID("rp-sign").generate()
        private val uploads: Path = Files.createTempDirectory("multipart-refusal")

        @JvmStatic
        @DynamicPropertySource
        fun rpProperties(registry: DynamicPropertyRegistry) {
            registry.add("zilath.openid4vp.client-id") { "https://rp.example" }
            registry.add("zilath.openid4vp.request-uri-base") { "https://rp.example/openid4vp/request" }
            registry.add("zilath.openid4vp.response-uri-base") { "https://rp.example/openid4vp/response" }
            registry.add("zilath.openid4vp.request-signing-key-jwk") { signingKey.toJSONString() }
            registry.add("spring.servlet.multipart.location") { uploads.toString() }
        }
    }

    @LocalServerPort
    var port = 0

    @Test
    fun `a multipart body is refused before any of it is written`() {
        for (endpoint in listOf("response", "request")) {
            Socket("127.0.0.1", port).use { socket ->
                socket.soTimeout = 5_000
                val start =
                    "--b\r\nContent-Disposition: form-data; name=\"response\"; filename=\"r\"\r\n\r\n" +
                        "personal-data".repeat(2_000)
                // The declared length is never sent: an answer can only come from who did not wait for it.
                socket.getOutputStream().write(
                    (
                        "POST /shop/api/openid4vp/$endpoint/ghost HTTP/1.1\r\nHost: rp.example\r\n" +
                            "Content-Type: Multipart/Form-Data; boundary=b\r\nContent-Length: 500000\r\n\r\n$start"
                    ).toByteArray(),
                )
                socket.getOutputStream().flush()
                val status = socket.getInputStream().bufferedReader().readLine()
                assertThat(status).describedAs(endpoint).contains("415")
                assertThat(uploads.toFile().list()).describedAs(endpoint).isEmpty()
            }
        }
    }

    @Test
    fun `the refusal is the usual JSON, not to be cached`() {
        val answer = post("/shop/api/openid4vp/response/ghost", "multipart/form-data; boundary=b", "--b--\r\n")
        assertThat(answer.statusCode()).isEqualTo(415)
        assertThat(answer.headers().firstValue("Content-Type")).hasValue("application/json")
        assertThat(answer.headers().firstValue("Cache-Control")).hasValue("no-store")
        assertThat(answer.headers().firstValue("Pragma")).hasValue("no-cache")
        assertThat(answer.body())
            .isEqualTo("""{"error":"invalid_request","error_description":"the content type is not supported"}""")
    }

    @Test
    fun `a form is served as before`() {
        val answer = post("/shop/api/openid4vp/response/ghost", "application/x-www-form-urlencoded", "error=x")
        assertThat(answer.statusCode()).isEqualTo(404)
    }

    private fun post(
        path: String,
        contentType: String,
        body: String,
    ): HttpResponse<String> =
        HttpClient.newHttpClient().send(
            HttpRequest
                .newBuilder(URI("http://127.0.0.1:$port$path"))
                .header("Content-Type", contentType)
                .POST(HttpRequest.BodyPublishers.ofString(body))
                .build(),
            HttpResponse.BodyHandlers.ofString(),
        )
}

/** What the starter registers the refusal on, without a container. */
class MultipartRefusalRegistrationTest {
    private val signingKey = ECKeyGenerator(Curve.P_256).keyID("rp-sign").generate()

    @Test
    fun `a servlet path written without its leading slash is followed all the same`() {
        for (written in listOf("api", "api/", "/api/")) {
            webStarterRunner(signingKey).withPropertyValues("spring.mvc.servlet.path=$written").run { context ->
                val registration = context.getBean("openId4VpMultipartFilter", FilterRegistrationBean::class.java)
                assertThat(registration.urlPatterns)
                    .describedAs(written)
                    .containsExactly("/api/openid4vp/request/*", "/api/openid4vp/response/*")
            }
        }
    }

    @Test
    fun `the auto-configuration names no Spring Boot web MVC type`() {
        // Spring reads every signature of a configuration class, and Spring Boot 4 moved these
        // types to a new package: naming one stops an application on 3.5 with TypeNotPresentException.
        val named =
            OpenId4VpAutoConfiguration::class.java.declaredMethods.flatMap { method ->
                (method.genericParameterTypes + method.genericReturnType).map { it.typeName }
            }
        assertThat(named).isNotEmpty().noneMatch { "org.springframework.boot.webmvc." in it }
    }
}

/** The same refusal where the application moves no path: the starter's defaults. */
@SpringBootTest(
    classes = [MultipartRefusalTest.TestApp::class],
    webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
    properties = [
        "zilath.openid4vp.client-id=https://rp.example",
        "zilath.openid4vp.request-uri-base=https://rp.example/openid4vp/request",
        "zilath.openid4vp.response-uri-base=https://rp.example/openid4vp/response",
    ],
)
class MultipartRefusalDefaultPathTest {
    @LocalServerPort
    var port = 0

    @Test
    fun `a multipart body is refused on the paths the controller maps`() {
        val answer =
            HttpClient.newHttpClient().send(
                HttpRequest
                    .newBuilder(URI("http://127.0.0.1:$port/openid4vp/response/ghost"))
                    .header("Content-Type", "multipart/mixed; boundary=b")
                    .POST(HttpRequest.BodyPublishers.ofString("--b--\r\n"))
                    .build(),
                HttpResponse.BodyHandlers.ofString(),
            )
        assertThat(answer.statusCode()).isEqualTo(415)
        assertThat(answer.body()).contains("the content type is not supported")
    }

    companion object {
        private val signingKey = ECKeyGenerator(Curve.P_256).keyID("rp-sign").generate()

        @JvmStatic
        @DynamicPropertySource
        fun signingKeyProperty(registry: DynamicPropertyRegistry) {
            registry.add("zilath.openid4vp.request-signing-key-jwk") { signingKey.toJSONString() }
        }
    }
}
