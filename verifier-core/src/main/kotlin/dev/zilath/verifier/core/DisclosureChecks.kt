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

import com.nimbusds.jwt.SignedJWT
import eu.europa.ec.eudi.sdjwt.Disclosure
import eu.europa.ec.eudi.sdjwt.SdJwt
import eu.europa.ec.eudi.sdjwt.SdJwtPresentationOps
import eu.europa.ec.eudi.sdjwt.vc.ClaimPathElement
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonObject
import kotlin.io.encoding.Base64

/*
 * What the disclosures of a verified SD-JWT may and may not say, beyond matching their
 * digests: checked after the EUDI library has matched them and before anything reads the
 * recreated claims.
 */

/**
 * A concrete path into the recreated claims — object member names and array indices,
 * never [ClaimPathSegment.AllElements].
 */
internal typealias ConcretePath = List<ClaimPathSegment>

/**
 * The claims of a verified SD-JWT with its selective disclosures resolved, and which of
 * their paths the holder revealed: a path is in [disclosedPaths] when a disclosure put it
 * there, itself or through one of its ancestors. Every other path is issuer plaintext.
 * [withheldContainers] are the objects and arrays among them that hold a digest no
 * disclosure matched ([SignedClaims.withheldContainers]).
 */
internal class RecreatedClaims(
    val claims: JsonObject,
    val disclosedPaths: Set<ConcretePath>,
    val withheldContainers: Set<ConcretePath>,
)

/**
 * RFC 9901 §4.2.1: a disclosed claim name MUST be a string and MUST NOT be `_sd` or `...`
 * (§7.1 step 3.c.ii.2: otherwise the SD-JWT MUST be rejected). The EUDI library enforces
 * this when issuing, not when verifying: it reads the name with `jsonPrimitive.content`,
 * so `5` became a claim named "5" and `null` one named "null", and a claim named `...`
 * reached the application (fourth internal review). Only the issuer can produce these —
 * the digest is signed — but the rule is the verifier's too, and it is checked here on the
 * disclosure as it travels, independently of what any version of the library tolerates.
 */
internal fun checkDisclosureNames(disclosures: List<Disclosure>) {
    for (disclosure in disclosures) {
        if (disclosure !is Disclosure.ObjectProperty) continue
        val decoded =
            runCatching { Json.parseToJsonElement(DISCLOSURE_BASE64.decode(disclosure.value).decodeToString()) }
                .getOrNull()
        val name = ((decoded as? JsonArray)?.getOrNull(1) as? JsonPrimitive)?.takeIf { it.isString }?.content
        if (name == null || name in RESERVED_CLAIM_NAMES) {
            reject(RejectionReason.DISCLOSURE_TAMPERED, "a disclosure does not name a valid claim")
        }
    }
}

/** Whether an object anywhere in [element] has a member named as only the SD-JWT machinery may be. */
internal fun holdsReservedName(element: JsonElement): Boolean =
    when (element) {
        is JsonObject -> element.any { (name, child) -> name in RESERVED_CLAIM_NAMES || holdsReservedName(child) }
        is JsonArray -> element.any(::holdsReservedName)
        is JsonPrimitive -> false
    }

/**
 * Resolves the disclosures of [sdJwt], whose signed form is [signed], and records which
 * paths they revealed. The caller has bounded the depth ([checkRecreatedDepth]): the library
 * copies the whole path for every claim it recreates, which a chain of disclosures turns
 * into memory with the square of its length.
 *
 * Wrapped because the library throws on shapes a trusted issuer can still sign: `_sd` that
 * is not an array, a disclosure whose name collides with a plaintext claim, an array
 * element disclosure referenced from `_sd`. [CredentialVerifier.verify] promises to throw
 * only when the pipeline itself breaks; before the fourth internal review these
 * exceptions escaped it. The library's message is not carried over: see [rejectionOf].
 */
internal fun recreateClaimsOf(
    sdJwt: SdJwt<SignedJWT>,
    signed: SignedClaims,
): RecreatedClaims {
    val (claims, disclosuresPerPath) =
        try {
            with(SIGNED_TEXT_OPS) { sdJwt.recreateClaimsAndDisclosuresPerClaim() }
        } catch (ignored: Exception) {
            reject(RejectionReason.DISCLOSURE_TAMPERED, "disclosures cannot be applied to the credential")
        }
    val disclosed =
        disclosuresPerPath
            .filterValues { it.isNotEmpty() }
            .keys
            .map { path -> path.value.map(::segmentOf) }
            .toSet()
    return RecreatedClaims(claims, disclosed, signed.withheldContainers())
}

/**
 * The EUDI library's own recreation, reading the payload as the text the issuer signed.
 * Its Nimbus flavour reads Nimbus's claims set, which holds a number beyond 64 bits or about
 * 17 digits as a `Double`: the application would get another number than the one signed.
 *
 * A top-level `"_sd": null` is left out: it names no digest, and the library refuses it.
 */
private val SIGNED_TEXT_OPS =
    SdJwtPresentationOps<SignedJWT> { jwt ->
        val payload = Json.parseToJsonElement(jwt.parsedParts[1].decodeToString()).jsonObject
        if (payload["_sd"] is JsonNull) JsonObject(payload - "_sd") else payload
    }

/**
 * RFC 9901 §7.1: a credential in which a digest is found more than once, in the payload or
 * through the disclosures, "MUST be rejected". The EUDI library does so, but does not see the
 * digests of an array directly inside a plaintext array: repeated there at each level, a few
 * kilobytes of disclosures stand for a credential too large to put back together.
 */
internal fun checkNoRepeatedDigest(signed: SignedClaims) {
    if (signed.repeatsADigest()) {
        reject(RejectionReason.DISCLOSURE_TAMPERED, "a digest stands more than once in the credential")
    }
}

/**
 * Refuses, before anything is recreated, a credential that would nest more than
 * [MAX_RECREATED_DEPTH] levels: each disclosure is measured on its own by
 * [checkPresentationLimits], and disclosures chained through each other's digests add up.
 * Real claims nest three to six levels.
 */
internal fun checkRecreatedDepth(signed: SignedClaims) {
    if (signed.recreatedDepth() > MAX_RECREATED_DEPTH) {
        reject(RejectionReason.MALFORMED, "the disclosed credential is nested too deeply")
    }
}

/**
 * SD-JWT VC (draft-ietf-oauth-sd-jwt-vc §3.2.2.2): `iss`, `nbf`, `exp`, `cnf`, `vct`,
 * `vct#integrity` and `status` MUST NOT be selectively disclosed. Every security check of
 * the pipeline reads them from the signed payload, where a selectively disclosed claim is
 * only a digest: a `status` behind a disclosure skipped the revocation check, an `exp`
 * behind one the expiry, whether the holder presented the disclosure or withheld it
 * (fourth internal review). The duty is the issuer's; the verifier refuses to be the one
 * that pays for a non-conformant issuer. A disclosure for any of these names, or for
 * anything below them, is refused here. A withheld one cannot be recognised — a digest is
 * opaque: a withheld `exp` leaves the credential without a plaintext `exp`, which is refused
 * anyway, but a withheld `status` looks exactly like a credential that has none, and only
 * the issuer can close that. `_sd_alg` is the SD-JWT machinery itself (RFC 9901 §4.1.1) and
 * joins them.
 */
internal fun checkEnvelopeIsPlaintext(recreated: RecreatedClaims) {
    val disclosedEnvelope =
        recreated.disclosedPaths.any { path ->
            (path.firstOrNull() as? ClaimPathSegment.Key)?.name in PLAINTEXT_ONLY_CLAIMS
        }
    if (disclosedEnvelope) rejectDisclosedEnvelope()
}

/**
 * The part of [checkEnvelopeIsPlaintext] that needs nothing recreated: a top-level envelope
 * claim that only a disclosure provides. It runs before the checks that read the envelope
 * from the signed payload, which would otherwise report such a claim as merely absent. A
 * disclosure that collides with a plaintext claim is left to [recreateClaimsOf].
 */
internal fun checkEnvelopeNotDisclosed(signed: SignedClaims) {
    if (signed.disclosedTopLevelNames().any { it in PLAINTEXT_ONLY_CLAIMS && it !in signed.payload }) {
        rejectDisclosedEnvelope()
    }
}

private fun rejectDisclosedEnvelope(): Nothing =
    reject(RejectionReason.MALFORMED, "a claim that must be in plaintext is selectively disclosed")

private fun segmentOf(element: ClaimPathElement): ClaimPathSegment =
    when (element) {
        is ClaimPathElement.Claim -> ClaimPathSegment.Key(element.name)
        is ClaimPathElement.ArrayElement -> ClaimPathSegment.Index(element.index)
        ClaimPathElement.AllArrayElements -> ClaimPathSegment.AllElements
    }

/** The deepest a recreated credential may nest, the payload itself counting as 1. */
internal const val MAX_RECREATED_DEPTH = 32

internal val RESERVED_CLAIM_NAMES = setOf("_sd", "...")

private val PLAINTEXT_ONLY_CLAIMS = setOf("iss", "nbf", "exp", "cnf", "vct", "vct#integrity", "status", "_sd_alg")

/** The decoder `eudi-lib-jvm-sdjwt-kt` reads disclosures with (its `Base64UrlNoPadding`). */
internal val DISCLOSURE_BASE64 = Base64.UrlSafe.withPadding(Base64.PaddingOption.ABSENT)
