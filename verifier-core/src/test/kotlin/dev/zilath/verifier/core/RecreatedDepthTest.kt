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
import kotlinx.serialization.json.jsonObject
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test
import java.time.Duration

/**
 * The depth a credential will have once its disclosures are applied: each disclosure is within
 * [PresentationLimits.maxDisclosureDepth], and those that hold each other's digests add up.
 */
class RecreatedDepthTest {
    private val tooDeep =
        VerificationResult.Rejected(RejectionReason.MALFORMED, "the disclosed credential is nested too deeply")

    /** The digest of a disclosure given as its JSON text, which is what [TestVectors.handMade] takes. */
    private fun digest(disclosure: String) = TestVectors.digestOf(TestVectors.encodeDisclosure(disclosure))

    /**
     * A claim of [links] array disclosures, each holding the next one's digest one array
     * down: the payload, the claim's array and one array per link but the last.
     */
    private fun arrayChain(
        links: Int,
        payload: Map<String, Any?> = emptyMap(),
    ): String {
        val chain = mutableListOf("""["salt0",1]""")
        repeat(links - 1) { index ->
            chain += """["salt${index + 1}",[{"...":"${digest(chain.last())}"}]]"""
        }
        val top = mapOf("..." to digest(chain.last()))
        return TestVectors.handMade(payload + ("chain" to listOf(top)), chain, referenced = false)
    }

    /** The same with objects: each disclosure's value is an object whose `_sd` names the next one. */
    private fun objectChain(links: Int): String {
        val chain = mutableListOf("""["salt0","c0",1]""")
        repeat(links - 1) { index ->
            chain += """["salt${index + 1}","c${index + 1}",{"_sd":["${digest(chain.last())}"]}]"""
        }
        return TestVectors.handMade(mapOf("_sd" to listOf(digest(chain.last()))), chain, referenced = false)
    }

    @Test
    fun `disclosures chained up to the bound verify, one level more is refused`() {
        // The payload is 1 and the claim's array 2: each further link adds one.
        val arrays = MAX_RECREATED_DEPTH - 1
        assertThat(verifyPresentation(arrayChain(arrays))).isInstanceOf(VerificationResult.Verified::class.java)
        assertThat(verifyPresentation(arrayChain(arrays + 1))).isEqualTo(tooDeep)
        val objects = MAX_RECREATED_DEPTH
        assertThat(verifyPresentation(objectChain(objects))).isInstanceOf(VerificationResult.Verified::class.java)
        assertThat(verifyPresentation(objectChain(objects + 1))).isEqualTo(tooDeep)
    }

    @Test
    fun `a chain as long as the disclosure limit allows is refused at once`() {
        val compact = arrayChain(PresentationLimits.DEFAULT_MAX_DISCLOSURES)
        val start = System.nanoTime()
        assertThat(verifyPresentation(compact)).isEqualTo(tooDeep)
        assertThat(Duration.ofNanos(System.nanoTime() - start)).isLessThan(Duration.ofSeconds(10))
    }

    @Test
    fun `plaintext nesting counts towards the same bound`() {
        fun nested(levels: Int): Any = if (levels == 0) 1 else listOf(nested(levels - 1))
        val accepted = TestVectors.handMade(mapOf("deep" to nested(MAX_RECREATED_DEPTH - 1)))
        assertThat(verifyPresentation(accepted)).isInstanceOf(VerificationResult.Verified::class.java)
        val refused = TestVectors.handMade(mapOf("deep" to nested(MAX_RECREATED_DEPTH)))
        assertThat(verifyPresentation(refused)).isEqualTo(tooDeep)
    }

    @Test
    fun `the checks on the signed payload and the key binding speak before the depth`() {
        val expired = arrayChain(MAX_RECREATED_DEPTH, mapOf("exp" to TestVectors.NOW.minusSeconds(3600).epochSecond))
        assertThat(verifyPresentation(expired))
            .isEqualTo(VerificationResult.Rejected(RejectionReason.EXPIRED, "credential is expired"))
        val deep = arrayChain(MAX_RECREATED_DEPTH)
        assertThat(verifyPresentation(deep, testContext(nonce = "another")))
            .isEqualTo(
                VerificationResult.Rejected(
                    RejectionReason.NONCE_MISMATCH,
                    "key binding nonce does not match the transaction",
                ),
            )
    }

    /**
     * [levels] array disclosures, each naming the one before it once where the library looks and
     * [repeats] times in an array directly inside an array, where it does not. Put back together,
     * the credential holds [repeats] + 1 times more at each level.
     */
    private fun multiplying(
        levels: Int,
        repeats: Int,
    ): String {
        val chain = mutableListOf("""["salt0",1]""")
        repeat(levels) { index ->
            val element = """{"...":"${digest(chain.last())}"}"""
            val hidden = List(repeats) { element }.joinToString(",")
            chain += """["salt${index + 1}",{"a":[$element],"b":[[$hidden]]}]"""
        }
        val top = mapOf("..." to digest(chain.last()))
        return TestVectors.handMade(mapOf("chain" to listOf(top)), chain, referenced = false)
    }

    @Test
    fun `a digest that stands twice is refused, wherever it stands and whatever it names`() {
        val refused =
            VerificationResult.Rejected(
                RejectionReason.DISCLOSURE_TAMPERED,
                "a digest stands more than once in the credential",
            )
        assertThat(verifyPresentation(multiplying(levels = 1, repeats = 1))).isEqualTo(refused)
        val decoy = mapOf("..." to digest("""["never presented",1]"""))
        val decoys = TestVectors.handMade(mapOf("a" to listOf(decoy), "b" to listOf(listOf(decoy))))
        assertThat(verifyPresentation(decoys)).isEqualTo(refused)
    }

    @Test
    fun `digests repeated to multiply the credential at each level cost no time`() {
        val compact = multiplying(levels = 7, repeats = 7)
        val start = System.nanoTime()
        assertThat(verifyPresentation(compact)).isInstanceOf(VerificationResult.Rejected::class.java)
        assertThat(Duration.ofNanos(System.nanoTime() - start)).isLessThan(Duration.ofSeconds(1))
    }

    @Test
    fun `digests that lead back to each other end the measure`() {
        // No real hash lets a credential do this: measured on the signed form directly.
        fun holding(digest: String) = Json.parseToJsonElement("""{"_sd":["$digest"]}""").jsonObject
        val disclosures =
            mapOf("a" to SignedDisclosure("x", holding("b")), "b" to SignedDisclosure("y", holding("a")))
        assertThat(SignedClaims(holding("a"), disclosures).recreatedDepth()).isEqualTo(3)
    }
}
