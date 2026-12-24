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

import com.nimbusds.jose.util.JSONObjectUtils
import com.nimbusds.jwt.SignedJWT
import eu.europa.ec.eudi.sdjwt.Disclosure
import eu.europa.ec.eudi.sdjwt.HashAlgorithm
import eu.europa.ec.eudi.sdjwt.SdJwt
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonObject
import java.security.MessageDigest
import java.util.Locale

/*
 * The signed form of a credential: the issuer payload, whose `_sd` and `...` members hold
 * digests, and the disclosures presented, each under its digest. It answers what the
 * recreated claims cannot: how deeply nested they will be, known before they are built, and
 * where a digest was left that no disclosure matched.
 */

/** A presented disclosure: the claim name (null for an array element) and the value. */
internal class SignedDisclosure(
    val name: String?,
    val value: JsonElement,
)

/**
 * [payload] as the issuer signed it, and the presented disclosures by digest. Nothing here
 * recurses through the digests, so a chain of disclosures of any length costs no stack.
 */
internal class SignedClaims(
    val payload: JsonObject,
    private val disclosures: Map<String, SignedDisclosure>,
) {
    /** The claim names that a presented disclosure puts at the top level of the credential. */
    fun disclosedTopLevelNames(): Set<String> =
        digestsOf(payload).mapNotNullTo(mutableSetOf()) { disclosures[it]?.name }

    /**
     * The nesting of the credential as it will be recreated, the payload itself counting as 1:
     * the payload's own, plus what each disclosure adds where its digest stands. Linear in the
     * size of the payload and the disclosures, each of which is measured once. A digest that
     * leads back to itself, which no hash function lets anyone build, adds nothing.
     */
    fun recreatedDepth(): Int {
        val root = shapeOf(payload, inArray = false)
        val shapes = mutableMapOf<String, Shape>()
        val depths = mutableMapOf<String, Int>()
        val pending = ArrayDeque(root.references.map { it.digest })
        while (pending.isNotEmpty()) {
            val digest = pending.last()
            val disclosure = disclosures[digest]
            val shape = shapes[digest]
            when {
                disclosure == null || digest in depths -> pending.removeLast()
                // Second visit: everything it refers to has been measured above it.
                shape != null -> {
                    depths[digest] = shape.total(depths)
                    pending.removeLast()
                }
                else -> {
                    val opened = shapeOf(disclosure.value, inArray = disclosure.name == null)
                    shapes[digest] = opened
                    opened.references
                        .filter { it.digest !in shapes }
                        .forEach { pending.addLast(it.digest) }
                }
            }
        }
        return root.total(depths)
    }

    /** Whether one digest stands in two places, in the payload or in what the disclosures hold. */
    fun repeatsADigest(): Boolean {
        val seen = mutableSetOf<String>()
        val disclosed = disclosures.values.map { shapeOf(it.value, inArray = it.name == null) }
        return (disclosed + shapeOf(payload, inArray = false))
            .flatMap { it.references }
            .any { !seen.add(it.digest) }
    }

    /**
     * The objects and arrays of the recreated credential that hold, in their signed form, a
     * digest no disclosure matched: a member or element the holder withheld, or a decoy, which
     * cannot be told apart. Paths are those of the recreated claims, where an array has lost
     * the elements withheld from it. To be called on a credential the disclosures apply to, and
     * in which no digest stands twice: what a digest discloses is walked wherever it stands.
     */
    fun withheldContainers(): Set<ConcretePath> {
        val withheld = mutableSetOf<ConcretePath>()
        val pending = ArrayDeque<Pair<JsonElement, ConcretePath>>()
        pending.addLast(payload to emptyList())
        while (pending.isNotEmpty()) {
            val (element, path) = pending.removeLast()
            val (children, complete) =
                when (element) {
                    is JsonObject -> membersOf(element)
                    is JsonArray -> elementsOf(element)
                    is JsonPrimitive -> emptyList<Pair<ClaimPathSegment, JsonElement>>() to true
                }
            if (!complete) withheld.add(path)
            children.forEach { (segment, child) -> pending.addLast(child to path + segment) }
        }
        return withheld
    }

    /** The members of [element] as recreated, and whether each of its digests was matched. */
    private fun membersOf(element: JsonObject): Pair<List<Pair<ClaimPathSegment, JsonElement>>, Boolean> {
        val digests = digestsOf(element)
        val disclosed =
            digests.mapNotNull { digest ->
                disclosures[digest]?.let { found -> found.name?.let { ClaimPathSegment.Key(it) to found.value } }
            }
        val plaintext = element.filterKeys { it != SD }.map { (name, child) -> ClaimPathSegment.Key(name) to child }
        return plaintext + disclosed to (disclosed.size == digests.size)
    }

    /** The elements of [element] as recreated, and whether each of its digests was matched. */
    private fun elementsOf(element: JsonArray): Pair<List<Pair<ClaimPathSegment, JsonElement>>, Boolean> {
        val present = element.mapNotNull(::resolved)
        val children = present.mapIndexed { index, child -> ClaimPathSegment.Index(index) to child }
        return children to (present.size == element.size)
    }

    /** An array element as recreated: itself, what its digest discloses, or null when withheld. */
    private fun resolved(element: JsonElement): JsonElement? {
        var current: JsonElement? = element
        val seen = mutableSetOf<String>()
        var digest = placeholderDigestOf(element)
        while (digest != null) {
            current = if (seen.add(digest)) disclosures[digest]?.value else null
            digest = current?.let(::placeholderDigestOf)
        }
        return current
    }

    /** A digest standing [offset] containers deep: what it discloses nests from there on. */
    private class Reference(
        val offset: Int,
        val digest: String,
    )

    /** One document, the payload or a disclosure's value: its own nesting and its digests. */
    private class Shape(
        val depth: Int,
        val references: List<Reference>,
    ) {
        fun total(depths: Map<String, Int>): Int =
            references.fold(depth) { deepest, reference ->
                maxOf(deepest, reference.offset + (depths[reference.digest] ?: 0))
            }
    }

    private class Node(
        val element: JsonElement,
        val level: Int,
        val inArray: Boolean,
    )

    private fun shapeOf(
        document: JsonElement,
        inArray: Boolean,
    ): Shape {
        var depth = 0
        val references = mutableListOf<Reference>()
        val pending = ArrayDeque(listOf(Node(document, 0, inArray)))
        while (pending.isNotEmpty()) {
            val node = pending.removeLast()
            val element = node.element
            val placeholder = if (node.inArray) placeholderDigestOf(element) else null
            // The digest is replaced by what it discloses: the wrapper adds no level.
            if (placeholder != null) references.add(Reference(node.level, placeholder))
            if (placeholder != null || element is JsonPrimitive) continue
            val inside = node.level + 1
            depth = maxOf(depth, inside)
            pending.addAll(childrenOf(element, inside))
            if (element is JsonObject) digestsOf(element).forEach { references.add(Reference(inside, it)) }
        }
        return Shape(depth, references)
    }

    private fun childrenOf(
        element: JsonElement,
        level: Int,
    ): List<Node> =
        when (element) {
            is JsonObject -> element.filterKeys { it != SD }.map { Node(it.value, level, inArray = false) }
            is JsonArray -> element.map { Node(it, level, inArray = true) }
            is JsonPrimitive -> emptyList()
        }
}

private const val SD = "_sd"
private const val PLACEHOLDER = "..."

private fun digestsOf(element: JsonObject): List<String> = (element[SD] as? JsonArray).orEmpty().mapNotNull(::stringOf)

/** RFC 9901 §4.2.4.2: an array element behind a disclosure is `{"...": digest}` and nothing else. */
private fun placeholderDigestOf(element: JsonElement): String? =
    (element as? JsonObject)?.takeIf { it.size == 1 }?.get(PLACEHOLDER)?.let(::stringOf)

private fun stringOf(element: JsonElement): String? = (element as? JsonPrimitive)?.takeIf { it.isString }?.content

/** Whether [element] is a primitive, JSON null included, or has one at some depth beneath it. */
internal fun holdsPrimitive(element: JsonElement): Boolean =
    when (element) {
        is JsonPrimitive -> true
        is JsonObject -> element.values.any(::holdsPrimitive)
        is JsonArray -> element.any(::holdsPrimitive)
    }

/**
 * The signed form of [sdJwt], which the EUDI library has verified: its disclosures match
 * digests under `_sd_alg`, one it supports.
 */
internal fun signedClaimsOf(sdJwt: SdJwt<SignedJWT>): SignedClaims {
    val json = JSONObjectUtils.toJSONString(sdJwt.jwt.jwtClaimsSet.toJSONObject(true))
    val payload = Json.parseToJsonElement(json).jsonObject
    val alias = (payload["_sd_alg"] as? JsonPrimitive)?.content
    val algorithm = alias?.let(HashAlgorithm::fromString) ?: HashAlgorithm.SHA_256
    val digest = MessageDigest.getInstance(algorithm.alias.uppercase(Locale.ROOT))
    val byDigest =
        sdJwt.disclosures.associate { disclosure ->
            val (name, value) = disclosure.claim()
            val named = name.takeIf { disclosure is Disclosure.ObjectProperty }
            DISCLOSURE_BASE64.encode(digest.digest(disclosure.value.toByteArray(Charsets.US_ASCII))) to
                SignedDisclosure(named, value)
        }
    return SignedClaims(payload, byDigest)
}
