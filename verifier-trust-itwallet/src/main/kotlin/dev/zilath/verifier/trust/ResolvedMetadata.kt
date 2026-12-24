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
package dev.zilath.verifier.trust

import com.nimbusds.jose.jwk.JWK

/*
 * What the leaf's RESOLVED `openid_credential_issuer` metadata grants — after the immediate
 * superior's metadata, the constraints and every superior's policy — and nothing else.
 */

/**
 * The keys the leaf signs credentials with: its resolved `jwks`, or the chain fails.
 *
 * No fallback. Falling back to the leaf's federation keys turned a metadata_policy that
 * RESTRICTS openid_credential_issuer.jwks into one that widens: policy removes the key set,
 * the fallback hands over a different, unconstrained one. A leaf that published no
 * openid_credential_issuer at all got the same gift. Federation keys sign entity
 * statements; credential keys sign credentials. The separation is the point.
 *
 * Keys the issuer says are not for signing are left out: see [maySignCredentials].
 */
internal fun credentialKeysOf(issuerMetadata: Map<*, *>?): List<JWK> {
    val published = (issuerMetadata?.get("jwks") as? Map<*, *>)?.get("keys") as? List<*>
    // Without `key_ops`, read already: an operation JWK.parse does not know would drop the key,
    // and RFC 7517 §4.3 lets an issuer name one.
    val usable = published.orEmpty().filter(::maySignCredentials).map { (it as Map<*, *>) - "key_ops" }
    return jwksOf(mapOf("keys" to usable)).ifEmpty {
        trustFail("the resolved metadata advertises no credential signing keys")
    }
}

/**
 * Whether the published [key] may verify a credential: not one whose `use` is other than `sig`
 * (OID-FED 1.0 §5.2.1 requires `use` where signing and encryption keys share a set), whose
 * `key_ops` is not a list, or lists operations of which none is `sign` or `verify`, or that is
 * `revoked` with the reason `compromised`. `sign` and an empty list are let through: a public key
 * derived from a private one is published with them. `exp`, `nbf` and
 * the other reasons for revocation are not looked at: a long-lived credential signed while the
 * key was good stays valid.
 */
private fun maySignCredentials(key: Any?): Boolean {
    val entry = key as? Map<*, *> ?: return false
    return (entry["use"] == null || entry["use"] == "sig") &&
        allowsSignatures(entry["key_ops"]) &&
        (entry["revoked"] as? Map<*, *>)?.get("reason") != "compromised"
}

private fun allowsSignatures(operations: Any?): Boolean =
    when (operations) {
        null -> true
        is List<*> -> operations.isEmpty() || "sign" in operations || "verify" in operations
        else -> false
    }

/**
 * The credential types the leaf may issue: the `vct` of every SD-JWT entry (`dc+sd-jwt`,
 * or the earlier `vc+sd-jwt`) in its RESOLVED `credential_configurations_supported` —
 * after the immediate superior's metadata and every superior's policy, so a superior that
 * restricts the section restricts the types, on the chains that go through its statement: another
 * member allowed to have subordinates can vouch for the same entity without the restriction.
 *
 * IT-Wallet 1.4.6 §6.12.1 requires a relying party to check "that the Credential Issuer
 * is allowed in the issuance of the Credential of their interest". Before the fourth
 * internal review nothing did: any member of the federation, in any role, that published
 * credential signing keys could issue any type — a relying party a disability card. The
 * section is REQUIRED in credential issuer metadata by OpenID4VCI 1.0, and essential in
 * the production anchor's policy; a leaf that lacks it, or lists no SD-JWT entry, gets an
 * empty set, which authorises nothing.
 *
 * What this cannot stop is a member that holds its own federation key declaring a type in
 * its own configuration: only a superior's metadata or policy on the section, or trust
 * marks — which this library does not check — bind the role from above.
 */
internal fun credentialTypesOf(issuerMetadata: Map<*, *>?): Set<String> {
    val configurations = issuerMetadata?.get("credential_configurations_supported") as? Map<*, *> ?: return emptySet()
    return configurations.values
        .mapNotNull { entry -> (entry as? Map<*, *>)?.takeIf { it["format"] in SD_JWT_FORMATS }?.get("vct") as? String }
        .toSet()
}

private val SD_JWT_FORMATS = setOf("dc+sd-jwt", "vc+sd-jwt")
