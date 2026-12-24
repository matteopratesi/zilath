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

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import org.assertj.core.api.Assertions.assertThatCode
import org.assertj.core.api.Assertions.assertThatIllegalArgumentException
import org.junit.jupiter.api.Test

/** A query carries only the members OpenID4VP defines, under ids of its grammar. */
class DcqlMembersTest {
    private fun request(
        credential: String,
        query: String = "",
        id: String = "pid",
    ): PresentationRequest {
        val rest = if (query.isEmpty()) "" else ", $query"
        val dcql = """{"credentials": [{"id": "$id", $credential}]$rest}"""
        return PresentationRequest(Json.parseToJsonElement(dcql).jsonObject, id)
    }

    private val sdJwt = """"format": "dc+sd-jwt", "meta": {"vct_values": ["urn:ced"]}"""
    private val mdoc = """"format": "mso_mdoc", "meta": {"doctype_value": "eu.europa.ec.av.1"}"""

    @Test
    fun `a member OpenID4VP does not define is refused, by name`() {
        val refused =
            mapOf(
                "claim_set" to { request(sdJwt, query = """"claim_set": []""") },
                "claim" to { request("""$sdJwt, "claim": [{"path": ["age"]}]""") },
                "vct_value" to
                    { request(""""format": "dc+sd-jwt", "meta": {"vct_values": ["urn:ced"], "vct_value": []}""") },
                "value" to { request("""$sdJwt, "claims": [{"path": ["age"], "value": [18]}]""") },
                "Values" to { request("""$sdJwt, "claims": [{"path": ["age"], "Values": [18]}]""") },
                "intent_to_retain" to
                    { request("""$sdJwt, "claims": [{"path": ["age"], "intent_to_retain": false}]""") },
            )
        for ((member, build) in refused) {
            assertThatIllegalArgumentException()
                .describedAs(member)
                .isThrownBy { build() }
                .withMessageContaining("member $member")
        }
    }

    @Test
    fun `the members OpenID4VP defines are read as before`() {
        assertThatCode {
            request(
                """$sdJwt, "multiple": false, "require_cryptographic_holder_binding": true,
                   "claims": [{"id": "a", "path": ["age"], "values": [18]}], "claim_sets": [["a"]]""",
                id = "A-b_1",
            )
            request("""$mdoc, "claims": [{"path": ["ns", "age_over_18"], "intent_to_retain": false}]""")
        }.doesNotThrowAnyException()
    }

    @Test
    fun `a credential query id outside the DCQL grammar is refused`() {
        for (id in listOf("", "my pid", "pid.1", "pid/1")) {
            assertThatIllegalArgumentException()
                .describedAs(id)
                .isThrownBy { request(sdJwt, id = id) }
                .withMessageContaining("credential query id")
        }
    }
}
