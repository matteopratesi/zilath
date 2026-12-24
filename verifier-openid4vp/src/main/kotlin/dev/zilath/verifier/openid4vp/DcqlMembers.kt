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

import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject

/*
 * The members OpenID4VP 1.0 defines for each object of a DCQL query (§6, §6.1, §6.3 and
 * Appendices B.2.3, B.2.4, B.3.5), for the formats requested here. The specification has
 * wallets ignore any other, and that is why they are refused here: a misspelled `values` or
 * `claims` would be signed, ignored by the wallet and never checked. A member a later version
 * of DCQL adds therefore needs a release of this library.
 */
private val QUERY_MEMBERS = setOf("credentials", "credential_sets")
private val CREDENTIAL_QUERY_MEMBERS =
    setOf(
        "id",
        "format",
        "multiple",
        "meta",
        "trusted_authorities",
        "require_cryptographic_holder_binding",
        "claims",
        "claim_sets",
    )
private val META_MEMBERS = setOf("vct_values", "doctype_value")
private val CLAIM_MEMBERS = setOf("id", "path", "values")
private val MDOC_CLAIM_MEMBERS = CLAIM_MEMBERS + "intent_to_retain"

/**
 * Refuses a member of [dcqlQuery] or of its [credentialQuery] that OpenID4VP 1.0 does not
 * define. What is not the object or array it should be is left to the check that reads it.
 */
internal fun requireDefinedMembers(
    dcqlQuery: JsonObject,
    credentialQuery: JsonObject,
) {
    requireOnly(dcqlQuery, QUERY_MEMBERS, "query")
    requireOnly(credentialQuery, CREDENTIAL_QUERY_MEMBERS, "credential query")
    (credentialQuery["meta"] as? JsonObject)?.let { requireOnly(it, META_MEMBERS, "meta") }
    val claimMembers = if (credentialFormatOf(credentialQuery) == MSO_MDOC) MDOC_CLAIM_MEMBERS else CLAIM_MEMBERS
    (credentialQuery["claims"] as? JsonArray)
        ?.filterIsInstance<JsonObject>()
        ?.forEach { requireOnly(it, claimMembers, "claim") }
}

private fun requireOnly(
    element: JsonObject,
    members: Set<String>,
    where: String,
) {
    val other = element.keys.firstOrNull { it !in members }
    require(other == null) { "dcql_query $where has the member $other, which is not defined for it" }
}
