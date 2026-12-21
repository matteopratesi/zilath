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
@file:OptIn(InternalZilathApi::class)

package dev.zilath.verifier.core

import eu.europa.ec.eudi.sdjwt.DisclosableObjectSpecBuilder
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test

/**
 * [requestedClaimsOf]: the DCQL rules of [RequestedClaims] applied to a plain two-level JSON
 * object, namespace then element, as `verifier-mdoc` hands it. Where an SD-JWT VC can carry
 * the same claims, the result is compared with what the SD-JWT verifier returns for the same
 * request: the two must not drift apart.
 */
class RequestedClaimsOfTest {
    private val namespace = "eu.europa.ec.av.1"

    private val elements =
        json(
            """{"$namespace":{"age_over_18":true,"age_over_21":false,"given_name":"Ada","family_name":"Lovelace"}}""",
        )

    /** The same elements as an SD-JWT VC, the namespace being a nested object. */
    private val sdJwtSpec: DisclosableObjectSpecBuilder.() -> Unit = {
        objClaim(namespace) {
            sdClaim("age_over_18", true)
            sdClaim("age_over_21", false)
            sdClaim("given_name", "Ada")
            sdClaim("family_name", "Lovelace")
        }
    }

    private fun json(text: String) = Json.parseToJsonElement(text) as JsonObject

    private fun requested(
        element: String,
        id: String? = null,
        values: List<JsonPrimitive>? = null,
    ) = RequestedClaim(listOf(ClaimPathSegment.Key(namespace), ClaimPathSegment.Key(element)), id, values)

    private fun path(vararg keys: String) = RequestedClaim(keys.map { ClaimPathSegment.Key(it) })

    /** What the SD-JWT verifier returns for [query] over the same claims: null when it rejects. */
    private fun viaSdJwt(query: RequestedClaims): JsonObject? =
        when (
            val result =
                verifyPresentation(
                    TestVectors.vectorWith(claims = sdJwtSpec),
                    testContext(requestedClaims = query),
                )
        ) {
            is VerificationResult.Verified -> JsonObject(result.claims.claims.filterKeys { it != "iss" && it != "vct" })
            is VerificationResult.Rejected -> {
                assertThat(result.reason).isEqualTo(RejectionReason.QUERY_NOT_SATISFIED)
                assertThat(result.detail).isEqualTo("presentation does not disclose what was requested")
                null
            }
        }

    /** The result for [query], asserted equal to the SD-JWT path's. */
    private fun outcome(query: RequestedClaims): JsonObject? =
        requestedClaimsOf(elements, query).also { assertThat(it).isEqualTo(viaSdJwt(query)) }

    @Test
    fun `only the requested elements come out`() {
        val result = outcome(RequestedClaims(listOf(requested("age_over_18"), requested("given_name"))))
        assertThat(result).isEqualTo(json("""{"$namespace":{"age_over_18":true,"given_name":"Ada"}}"""))
    }

    @Test
    fun `a whole namespace can be requested`() {
        assertThat(outcome(RequestedClaims(listOf(path(namespace))))).isEqualTo(elements)
    }

    @Test
    fun `claim sets accept the second combination when the first is not satisfied`() {
        val query =
            RequestedClaims(
                listOf(
                    requested("birth_date", id = "b"),
                    requested("age_over_18", id = "a"),
                    requested("given_name", id = "g"),
                ),
                claimSets = listOf(listOf("b"), listOf("a", "g")),
            )
        assertThat(outcome(query))
            .isEqualTo(json("""{"$namespace":{"age_over_18":true,"given_name":"Ada"}}"""))
    }

    private fun twoCombinations(vararg sets: List<String>) =
        RequestedClaims(
            listOf(
                requested("given_name", id = "g"),
                requested("family_name", id = "f"),
                requested("age_over_18", id = "a"),
            ),
            claimSets = sets.toList(),
        )

    @Test
    fun `claim sets keep only the first satisfied combination when two are satisfied`() {
        val query = twoCombinations(listOf("g", "a"), listOf("f"))
        assertThat(outcome(query))
            .isEqualTo(json("""{"$namespace":{"given_name":"Ada","age_over_18":true}}"""))
    }

    @Test
    fun `claim sets follow the order given, not the order of the claims`() {
        val query = twoCombinations(listOf("f"), listOf("g", "a"))
        assertThat(outcome(query)).isEqualTo(json("""{"$namespace":{"family_name":"Lovelace"}}"""))
    }

    @Test
    fun `claim sets skip an unsatisfied first combination and keep only the second`() {
        val query =
            RequestedClaims(
                listOf(
                    requested("nickname", id = "n"),
                    requested("given_name", id = "g"),
                    requested("family_name", id = "f"),
                ),
                claimSets = listOf(listOf("n", "g"), listOf("f"), listOf("g")),
            )
        assertThat(outcome(query)).isEqualTo(json("""{"$namespace":{"family_name":"Lovelace"}}"""))
    }

    @Test
    fun `claim sets with no satisfied combination are not satisfied`() {
        val query =
            RequestedClaims(
                listOf(
                    requested("birth_date", id = "b"),
                    requested("age_over_18", id = "a"),
                    requested("nickname", id = "n"),
                ),
                claimSets = listOf(listOf("b"), listOf("a", "n")),
            )
        assertThat(outcome(query)).isNull()
    }

    @Test
    fun `values that match keep the element`() {
        val query = RequestedClaims(listOf(requested("age_over_18", values = listOf(JsonPrimitive(true)))))
        assertThat(outcome(query)).isEqualTo(json("""{"$namespace":{"age_over_18":true}}"""))
    }

    @Test
    fun `values that do not match, in value or in type, are not satisfied`() {
        val other = RequestedClaims(listOf(requested("age_over_18", values = listOf(JsonPrimitive(false)))))
        val text = RequestedClaims(listOf(requested("age_over_18", values = listOf(JsonPrimitive("true")))))
        assertThat(outcome(other)).isNull()
        assertThat(outcome(text)).isNull()
    }

    @Test
    fun `an element left out for its value does not come out when another combination decided`() {
        val query =
            RequestedClaims(
                listOf(
                    requested("age_over_21", id = "a", values = listOf(JsonPrimitive(true))),
                    requested("given_name", id = "g"),
                ),
                claimSets = listOf(listOf("a"), listOf("g")),
            )
        assertThat(outcome(query)).isEqualTo(json("""{"$namespace":{"given_name":"Ada"}}"""))
    }

    @Test
    fun `a requested element that is missing is not satisfied`() {
        assertThat(outcome(RequestedClaims(listOf(requested("nickname"))))).isNull()
        assertThat(outcome(RequestedClaims(listOf(requested("given_name"), requested("nickname"))))).isNull()
        assertThat(outcome(RequestedClaims(listOf(path("another.namespace", "given_name"))))).isNull()
    }

    @Test
    fun `an empty object satisfies nothing`() {
        val query = RequestedClaims(listOf(requested("given_name")))
        assertThat(requestedClaimsOf(JsonObject(emptyMap()), query)).isNull()
    }

    @Test
    fun `there is no empty request to apply`() {
        // The SD-JWT path takes a null request to mean "what the holder disclosed", which an
        // mdoc has no equivalent of (the wallet may add elements): RequestedClaims refuses an
        // empty list, so the function is never asked for it.
        org.junit.jupiter.api
            .assertThrows<IllegalArgumentException> { RequestedClaims(emptyList()) }
    }
}
