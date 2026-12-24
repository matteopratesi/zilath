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
package dev.zilath.verifier.core

import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import org.assertj.core.api.Assertions.assertThat
import org.assertj.core.api.Assertions.assertThatThrownBy
import org.junit.jupiter.api.Test
import java.time.Duration

/** What an object prints when it ends up in a log: no claim value, no presentation, no nonce. */
class ResultTextTest {
    private val claims = DisclosedClaims(JsonObject(mapOf("given_name" to JsonPrimitive("Ada"))))

    @Test
    fun `claims print their names and no value`() {
        assertThat(claims.toString()).isEqualTo("DisclosedClaims(claims=[given_name])")
        assertThat(VerificationResult.Verified(claims).toString()).contains("given_name").doesNotContain("Ada")
    }

    @Test
    fun `a presentation prints its length only`() {
        assertThat(RawPresentation.SdJwtVcPresentation("secret~kb").toString())
            .isEqualTo("SdJwtVcPresentation(length=9)")
        assertThat(RawPresentation.MdocPresentation("secret").toString()).isEqualTo("MdocPresentation(length=6)")
    }

    @Test
    fun `a context prints no nonce`() {
        assertThat(testContext().toString())
            .contains(TestVectors.AUDIENCE)
            .doesNotContain(TestVectors.NONCE)
    }

    @Test
    fun `a blank nonce is refused, a short one accepted`() {
        listOf("", "  ").forEach {
            assertThatThrownBy { testContext(nonce = it) }
                .isInstanceOf(IllegalArgumentException::class.java)
                .hasMessage("the expected nonce must not be blank")
        }
        assertThat(testContext(nonce = "n").expectedNonce).isEqualTo("n")
    }

    @Test
    fun `the key binding window must be positive`() {
        listOf(Duration.ZERO, Duration.ofSeconds(-1)).forEach {
            assertThatThrownBy { testContext(keyBindingMaxAge = it) }
                .isInstanceOf(IllegalArgumentException::class.java)
                .hasMessage("keyBindingMaxAge must be positive")
        }
    }

    @Test
    fun `the status list freshness window is positive and at most 3650 days`() {
        listOf(Duration.ZERO, Duration.ofSeconds(-1), Duration.ofDays(3650).plusSeconds(1)).forEach {
            assertThatThrownBy { OAuthStatusListChecker({ "" }, maxAge = it) }
                .isInstanceOf(IllegalArgumentException::class.java)
        }
        OAuthStatusListChecker({ "" }, maxAge = Duration.ofDays(3650))
    }
}
