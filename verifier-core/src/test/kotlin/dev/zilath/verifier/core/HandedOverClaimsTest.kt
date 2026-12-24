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

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonPrimitive
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Assertions.assertTimeoutPreemptively
import org.junit.jupiter.api.Test
import java.math.BigDecimal
import java.math.BigInteger
import java.time.Duration

/** The claims reach the application as the issuer signed them, and `values` compares them as JSON. */
class HandedOverClaimsTest {
    private fun requested(
        name: String,
        vararg values: JsonPrimitive,
    ): RequestedClaims {
        val path = listOf(ClaimPathSegment.Key(name))
        return RequestedClaims(listOf(RequestedClaim(path, values = values.toList().ifEmpty { null })))
    }

    private fun verify(
        compact: String,
        requested: RequestedClaims,
    ) = verifyPresentation(compact, testContext(requestedClaims = requested))

    private fun claimOf(
        compact: String,
        name: String,
    ): String {
        val result = verify(compact, requested(name)) as VerificationResult.Verified
        return result.claims.claims
            .getValue(name)
            .jsonPrimitive.content
    }

    @Test
    fun `a plaintext number beyond 64 bits or 17 digits is handed over as signed`() {
        val integer = BigInteger("18446744073709551617")
        val decimal = BigDecimal("0.12345678901234567890123")
        val compact = TestVectors.handMade(payload = mapOf("serial" to integer, "ratio" to decimal))
        assertThat(claimOf(compact, "serial")).isEqualTo(integer.toString())
        assertThat(claimOf(compact, "ratio")).isEqualTo(decimal.toString())
    }

    @Test
    fun `a plaintext top-level null is handed over as the null it is`() {
        val compact = TestVectors.handMade(payload = mapOf("middle_name" to null, "given_name" to "Ada"))
        val result = verify(compact, requested("middle_name")) as VerificationResult.Verified
        assertThat(result.claims.claims["middle_name"]).isEqualTo(JsonNull)
    }

    @Test
    fun `a null _sd names no digest and refuses nobody`() {
        val compact = TestVectors.handMade(payload = mapOf("_sd" to null, "given_name" to "Ada"))
        assertThat(claimOf(compact, "given_name")).isEqualTo("Ada")
    }

    @Test
    fun `a number of any length is compared in bounded time`() {
        val long = Json.parseToJsonElement("9".repeat(2_000_000)) as JsonPrimitive
        assertTimeoutPreemptively(Duration.ofSeconds(5)) {
            assertThat(equalsInJson(JsonPrimitive("18"), long)).isFalse()
            assertThat(equalsInJson(JsonPrimitive(18), long)).isFalse()
            assertThat(equalsInJson(long, JsonPrimitive(18))).isFalse()
            assertThat(equalsInJson(JsonPrimitive(true), long)).isFalse()
            assertThat(equalsInJson(long, long)).isTrue()
        }
    }

    @Test
    fun `numbers are read up to a thousand characters`() {
        val atLimit = Json.parseToJsonElement("1" + "0".repeat(999)) as JsonPrimitive
        val beyond = Json.parseToJsonElement("1" + "0".repeat(1000)) as JsonPrimitive
        assertThat(equalsInJson(Json.parseToJsonElement("1E999") as JsonPrimitive, atLimit)).isTrue()
        assertThat(equalsInJson(Json.parseToJsonElement("1E1000") as JsonPrimitive, beyond)).isFalse()
    }

    @Test
    fun `values compare numbers as numbers, disclosed and in plaintext`() {
        val disclosed =
            TestVectors.handMade(disclosures = listOf("""["s1","age",18.0]""", """["s2","count",1E2]"""))
        assertThat(verify(disclosed, requested("age", JsonPrimitive(18))))
            .isInstanceOf(VerificationResult.Verified::class.java)
        assertThat(verify(disclosed, requested("count", JsonPrimitive(100))))
            .isInstanceOf(VerificationResult.Verified::class.java)
        val plaintext = TestVectors.handMade(payload = mapOf("age" to 18.0))
        assertThat(verify(plaintext, requested("age", JsonPrimitive(18))))
            .isInstanceOf(VerificationResult.Verified::class.java)
    }

    @Test
    @OptIn(InternalZilathApi::class)
    fun `a string or a boolean never equals a number, nor each other`() {
        val claims =
            JsonObject(
                mapOf(
                    "age" to JsonPrimitive(18),
                    "text" to JsonPrimitive("18"),
                    "flag" to JsonPrimitive(true),
                    "word" to JsonPrimitive("true"),
                ),
            )
        assertThat(requestedClaimsOf(claims, requested("age", JsonPrimitive("18")))).isNull()
        assertThat(requestedClaimsOf(claims, requested("text", JsonPrimitive(18)))).isNull()
        assertThat(requestedClaimsOf(claims, requested("flag", JsonPrimitive("true")))).isNull()
        assertThat(requestedClaimsOf(claims, requested("word", JsonPrimitive(true)))).isNull()
        assertThat(requestedClaimsOf(claims, requested("age", JsonPrimitive(19)))).isNull()
        assertThat(requestedClaimsOf(claims, requested("flag", JsonPrimitive(true)))).isNotNull()
    }

    @Test
    fun `a reserved key left in what would be handed over is refused`() {
        val digest = TestVectors.digestOf(TestVectors.encodeDisclosure("""["s","hidden"]"""))
        val residues =
            mapOf(
                "outside an array" to TestVectors.handMade(payload = mapOf("extra" to mapOf("..." to digest))),
                "beside another member" to
                    TestVectors.handMade(payload = mapOf("extra" to listOf(mapOf("..." to digest, "k" to 1)))),
                "in a disclosed object" to
                    TestVectors.handMade(disclosures = listOf("""["s1","extra",{"a":{"...":"$digest"}}]""")),
            )
        residues.forEach { (shape, compact) ->
            assertThat(verify(compact, requested("extra")))
                .`as`(shape)
                .isEqualTo(
                    VerificationResult.Rejected(
                        RejectionReason.DISCLOSURE_TAMPERED,
                        "a claim to hand over holds a reserved key",
                    ),
                )
        }
    }

    @Test
    fun `a reserved key in a claim nobody asked for refuses nobody`() {
        val compact =
            TestVectors.handMade(
                payload = mapOf("extra" to mapOf("..." to "digest"), "given_name" to "Ada"),
            )
        assertThat(verify(compact, requested("given_name"))).isInstanceOf(VerificationResult.Verified::class.java)
    }

    @Test
    fun `withheld elements and members at any depth leave no reserved key behind`() {
        val compact =
            TestVectors.vectorWith(disclose = { false }) {
                objClaim("nested") {
                    sdClaim("secret", "x")
                    claim("shown", "y")
                    arrClaim("list") {
                        claim("a")
                        sdClaim("b")
                        arrClaim {
                            sdClaim("c")
                            claim("d")
                        }
                        objClaim {
                            sdClaim("e", "f")
                            claim("g", "h")
                        }
                    }
                }
            }
        val result = verify(compact, requested("nested")) as VerificationResult.Verified
        assertThat(result.claims.claims.toString()).doesNotContain("_sd", "...")
    }
}
