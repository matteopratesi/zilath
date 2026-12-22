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

import dev.zilath.verifier.core.ClaimPathSegment
import dev.zilath.verifier.core.RequestedClaims
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive

/*
 * What a DCQL query for an mdoc has of its own (OpenID4VP 1.0 Appendix B.2, §7.2). As in
 * Dcql.kt, everything here throws IllegalArgumentException when the request is constructed.
 */

/** The credential format identifier of an ISO/IEC 18013-5 mdoc (OpenID4VP 1.0 Appendix B.2). */
internal const val MSO_MDOC = "mso_mdoc"

/** The doctype, and the namespace, of a Proof of Age: Age Verification Profile, Annex A. */
internal const val PROOF_OF_AGE_DOC_TYPE = "eu.europa.ec.av.1"

/**
 * The doctype [credentialQuery] asks for, from `meta.doctype_value`: REQUIRED for an mdoc, and
 * one string, not a list (Appendix B.2.3). It is what the document's own type is checked against.
 */
internal fun docTypeOf(credentialQuery: JsonObject): String {
    val meta = requireNotNull(credentialQuery["meta"] as? JsonObject) { "dcql_query meta must be an object" }
    val docType = (meta["doctype_value"] as? JsonPrimitive)?.takeIf { it.isString && it.content.isNotBlank() }
    return requireNotNull(docType) { "dcql_query meta.doctype_value must be a non-blank string" }.content
}

/**
 * The elements [credentialQuery] asks an mdoc for.
 *
 * `claims` may be left out of a DCQL query, which then asks for nothing the holder can choose
 * to disclose (§6.4.1). Every element of an mdoc is one of those, so for an mdoc it would be a
 * request for nothing, and it is refused. A path is a namespace and an element, two strings and
 * no more (§7.2). `intent_to_retain: true` says that the value will be kept (Appendix B.2.4):
 * this library keeps nothing, and an application that keeps the values cannot ask with it.
 */
internal fun requestedElementsOf(credentialQuery: JsonObject): RequestedClaims {
    val requested =
        requireNotNull(requestedClaimsOf(credentialQuery)) { "dcql_query for an mdoc must have a claims array" }
    require(requested.claims.all { claim -> claim.path.size == 2 && claim.path.all { it is ClaimPathSegment.Key } }) {
        "dcql_query path into an mdoc must be a namespace and an element, two strings"
    }
    val intents = (credentialQuery["claims"] as JsonArray).mapNotNull { (it as JsonObject)["intent_to_retain"] }
    require(intents.all { it.isJsonBoolean(false) }) {
        "dcql_query intent_to_retain must be false or absent: nothing of a presentation is retained"
    }
    return requested
}
