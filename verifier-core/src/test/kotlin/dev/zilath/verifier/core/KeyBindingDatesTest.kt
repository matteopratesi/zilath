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

import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test
import java.time.Duration

/** The key binding's own `exp` and `nbf`, and the holder key the credential names. */
class KeyBindingDatesTest {
    private val window = VerificationContext.DEFAULT_KEY_BINDING_MAX_AGE.seconds
    private val now = TestVectors.NOW.epochSecond

    private fun verifyWith(vararg claims: Pair<String, Any?>) =
        verifyPresentation(TestVectors.vector(kbClaims = mapOf(*claims)))

    private fun rejected(detail: String) = VerificationResult.Rejected(RejectionReason.INVALID_KEY_BINDING, detail)

    @Test
    fun `a key binding expired beyond the window is rejected`() {
        assertThat(verifyWith("exp" to now - window - 1)).isEqualTo(rejected("key binding is expired"))
    }

    @Test
    fun `a key binding not valid until beyond the window is rejected`() {
        assertThat(verifyWith("nbf" to now + window + 1)).isEqualTo(rejected("key binding is not yet valid"))
    }

    @Test
    fun `an exp or nbf that is no date is rejected`() {
        assertThat(verifyWith("exp" to -1)).isEqualTo(rejected("key binding exp is not a plausible date"))
        assertThat(verifyWith("nbf" to -1)).isEqualTo(rejected("key binding nbf is not a plausible date"))
        listOf("exp", "nbf").forEach {
            assertThat(verifyWith(it to "soon"))
                .`as`(it)
                .isInstanceOf(VerificationResult.Rejected::class.java)
        }
    }

    @Test
    fun `a wallet whose clock drifts within the window is accepted`() {
        assertThat(verifyWith("exp" to now - window, "nbf" to now + window))
            .isInstanceOf(VerificationResult.Verified::class.java)
    }

    @Test
    fun `an unbounded window does not overflow the comparison`() {
        val compact = TestVectors.vector(kbClaims = mapOf("exp" to now + 60, "nbf" to now))
        assertThat(verifyPresentation(compact, testContext(keyBindingMaxAge = Duration.ofSeconds(Long.MAX_VALUE))))
            .isInstanceOf(VerificationResult.Verified::class.java)
    }

    @Test
    fun `a holder key published with its private part is rejected`() {
        val cnf = mapOf("jwk" to TestVectors.holderKey.toJSONObject())
        assertThat(verifyPresentation(TestVectors.handMade(payload = mapOf("cnf" to cnf))))
            .isEqualTo(rejected("key binding does not verify"))
        assertThat(verifyPresentation(TestVectors.handMade()))
            .isInstanceOf(VerificationResult.Verified::class.java)
    }
}
