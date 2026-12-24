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

import com.nimbusds.jose.JOSEObjectType
import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.JWSHeader
import com.nimbusds.jose.crypto.ECDSASigner
import com.nimbusds.jose.jwk.Curve
import com.nimbusds.jose.jwk.ECKey
import com.nimbusds.jose.jwk.KeyOperation
import com.nimbusds.jose.jwk.KeyUse
import com.nimbusds.jwt.JWTClaimsSet
import com.nimbusds.jwt.SignedJWT
import java.time.Clock
import java.time.Duration
import java.util.Date

/** The `openid_federation` client id prefix (IT-Wallet v1.4.6 §remote flow). */
const val OPENID_FEDERATION_PREFIX = "openid_federation:"

/** The `x509_hash` client id prefix (IT-Wallet v1.4.6 §remote flow). */
const val X509_HASH_PREFIX = "x509_hash:"

/**
 * Federation-side identity of the RP: what is needed to publish the entity
 * configuration at `/.well-known/openid-federation` and to onboard into a federation.
 *
 * The [federationKey] signs entity statements and is DISTINCT from the protocol keys in
 * [RpKeys]: federation trust and request signing must be independently rotatable.
 */
@Suppress("LongParameterList") // configuration surface: every axis is independent
data class RpFederationConfig(
    /** The RP's federation entity identifier: an HTTPS URL, the `sub` of its statements. */
    val entityId: String,
    /** EC P-256 key (with kid) signing the RP's own entity configuration. */
    val federationKey: ECKey,
    /** Entity ids of the superiors this RP is (or will be) registered under. */
    val authorityHints: List<String>,
    /** Shown to the user by the wallet and published as `organization_name`. */
    val organizationName: String,
    /**
     * Where the federation reaches the RP's operator, published as `federation_entity.contacts`.
     * At least one: the production IT-Wallet trust anchor's policy marks it essential, and a
     * wallet applying that policy treats metadata without it as broken (OpenID Federation
     * §6.1.4.2) — every presentation to the RP would fail.
     */
    val contacts: List<String>,
    /**
     * The RP's trust chain (its own entity configuration first, up to the anchor
     * statement), obtained from the federation on onboarding. When present it travels in
     * the JAR `trust_chain` header so wallets can validate the RP offline — until its
     * earliest `exp`: then the header is left out. Its shape is checked here. Federation
     * statements live about a day, so a long-running RP should give a [trustChainSource]
     * instead.
     */
    val trustChain: List<String> = emptyList(),
    /** How long each entity configuration is valid: positive, at most [MAX_STATEMENT_VALIDITY]. */
    val statementValidity: Duration = DEFAULT_STATEMENT_VALIDITY,
    /** Supplies a renewed chain for every request object; the alternative to [trustChain]. */
    val trustChainSource: TrustChainSource? = null,
    /**
     * The trust marks the federation issued to this relying party, published as `trust_marks`
     * (OpenID Federation 1.0 §3.1.2): IT-Wallet 1.4.6 onboarding (phase 4) has the relying
     * party add them to its entity configuration, where a wallet looks for proof that it may
     * ask for a credential. Each is checked here for the shape a wallet will check (see
     * [RpTrustMark]), not for its signature: the relying party does not hold the issuer's keys,
     * the wallet does. One that has expired is no longer published; a relying party that runs
     * past its marks' `exp` gives a [trustMarkSource] instead.
     */
    val trustMarks: List<RpTrustMark> = emptyList(),
    /** Supplies renewed trust marks for every entity configuration; the alternative to [trustMarks]. */
    val trustMarkSource: TrustMarkSource? = null,
    /**
     * The relying party's privacy policy, published as `federation_entity.policy_uri`.
     * IT-Wallet 1.4.7 REQUIRES it, as it does [logoUri], of a leaf entity; optional here, so
     * that a configuration without them still starts. An `https` URL.
     */
    val policyUri: String? = null,
    /** The relying party's logo, published as `federation_entity.logo_uri`; an `https` URL. */
    val logoUri: String? = null,
    /** The relying party's terms of service, published as `federation_entity.tos_uri`; an `https` URL. */
    val tosUri: String? = null,
) {
    init {
        // The spec mandates HTTPS entity ids with a host; plain http is tolerated for the
        // loopback hosts only. OpenID Federation entity identifiers carry no query and no fragment.
        val uri = httpsOrLoopbackUri(entityId)
        require(uri != null && uri.query == null && uri.fragment == null) {
            "the federation entity id must be an HTTPS URL with a host, no query, no fragment"
        }
        require(statementValidity > Duration.ZERO && statementValidity <= MAX_STATEMENT_VALIDITY) {
            "statementValidity must be positive (exp must follow iat) and at most $MAX_STATEMENT_VALIDITY"
        }
        requireFederationKey()
        requireHttpsWhenSet("policyUri", policyUri)
        requireHttpsWhenSet("logoUri", logoUri)
        requireHttpsWhenSet("tosUri", tosUri)
        require(authorityHints.isNotEmpty()) { "authorityHints must name at least one superior" }
        require(contacts.isNotEmpty() && contacts.none { it.isBlank() }) {
            "contacts must name at least one way to reach the operator (federation_entity.contacts is essential)"
        }
        require(trustChain.isEmpty() || trustChainSource == null) { "give either a trustChain or a trustChainSource" }
        // Not checked for expiry: a restart with a stale chain still serves, without the header.
        if (trustChain.isNotEmpty()) trustChainExpiryOf(trustChain, entityId)
        require(trustMarks.isEmpty() || trustMarkSource == null) { "give either trustMarks or a trustMarkSource" }
        trustMarks.forEach { trustMarkValidityOf(it, entityId) }
        authorityHints.forEach { hint ->
            val hintUri = runCatching { java.net.URI(hint) }.getOrNull()
            require(
                hintUri?.scheme == "https" &&
                    !hintUri.host.isNullOrBlank() &&
                    hintUri.query == null &&
                    hintUri.fragment == null,
            ) { "authority hint is not a valid entity id: $hint" }
        }
    }

    private fun requireFederationKey() {
        require(federationKey.isPrivate) { "federationKey must contain private key material" }
        require(federationKey.curve == Curve.P_256) { "federationKey must be a P-256 key (IT-Wallet profile)" }
        require(!federationKey.keyID.isNullOrBlank()) { "federationKey must carry a kid" }
        // One key, one purpose, as for the protocol keys (RFC 7517 §4.2, §4.4).
        require(federationKey.keyUse in setOf(null, KeyUse.SIGNATURE)) { "federationKey must not be marked use=enc" }
        require(federationKey.algorithm in setOf(null, JWSAlgorithm.ES256)) { "federationKey must be for ES256" }
        requireKeyOperations("federationKey", federationKey, KeyOperation.SIGN)
    }

    private fun requireHttpsWhenSet(
        name: String,
        url: String?,
    ) {
        if (url == null) return
        val uri = runCatching { java.net.URI(url) }.getOrNull()
        require(uri?.scheme == "https" && !uri.host.isNullOrBlank()) { "$name must be an https URL with a host" }
    }

    /** Nimbus keys serialize their private parameters: never let them reach a log. */
    override fun toString(): String = "RpFederationConfig(federationKey=kid:${federationKey.keyID})"

    companion object {
        val DEFAULT_STATEMENT_VALIDITY: Duration = Duration.ofDays(1)

        /** The longest accepted [statementValidity]: 3650 days, about ten years. */
        val MAX_STATEMENT_VALIDITY: Duration = Duration.ofDays(3650)
    }
}

/**
 * Builds the RP's signed Entity Configuration (IT-Wallet v1.4.6 §10.3.4): the JWS served
 * at `/.well-known/openid-federation`. Carries the `federation_entity` and
 * `openid_credential_verifier` metadata types; the protocol `jwks` publishes public halves
 * only: the request-signing key's, and the static response-encryption key's when one is
 * configured ([RpKeys.responseEncryptionKey]) — each transaction's own key travels in its
 * request object instead.
 */
object RpEntityConfiguration {
    /**
     * Returns the entity configuration as a signed JWS, ready to be served verbatim at
     * `/.well-known/openid-federation` with content type `application/entity-statement+jwt`.
     *
     * Self-issued and short-lived: `iss` equals `sub` equals the entity id, and validity
     * comes from [RpFederationConfig.statementValidity], so callers should rebuild it
     * rather than cache it indefinitely. Throws [IllegalArgumentException] if `client_id`
     * and the federation entity id disagree under the `openid_federation` scheme — a
     * mismatch a wallet would reject on every presentation (WP_086) — and if the federation
     * key is one of the protocol keys, or shares a kid with one.
     */
    fun build(
        config: RelyingPartyConfiguration,
        federation: RpFederationConfig,
        clock: Clock,
    ): String {
        val entityId = federation.entityId
        // With the openid_federation scheme the wallet checks client_id against our `sub`:
        // a mismatch here would fail every presentation (spec v1.4.6, WP_086).
        if (config.clientId.startsWith(OPENID_FEDERATION_PREFIX)) {
            require(config.clientId.removePrefix(OPENID_FEDERATION_PREFIX) == entityId) {
                "client_id and federation entityId must agree under the openid_federation scheme"
            }
        }
        requireDistinctKeys(
            listOfNotNull(
                config.keys.requestSigningKey,
                config.keys.responseEncryptionKey,
                federation.federationKey,
            ),
        )
        val now = clock.instant()
        val claims =
            JWTClaimsSet
                .Builder()
                .issuer(entityId)
                .subject(entityId)
                .issueTime(Date.from(now))
                .expirationTime(Date.from(now.plus(federation.statementValidity)))
                .claim("jwks", publicJwks(federation.federationKey))
                .claim("authority_hints", federation.authorityHints)
                .claim("metadata", metadata(config, federation, entityId))
                .apply {
                    val marks = trustMarksToPublish(federation, now)
                    if (marks.isNotEmpty()) {
                        claim("trust_marks", marks.map { mapOf("trust_mark_type" to it.type, "trust_mark" to it.jwt) })
                    }
                }.build()
        val jwt =
            SignedJWT(
                JWSHeader
                    .Builder(JWSAlgorithm.ES256)
                    .keyID(federation.federationKey.keyID)
                    .type(JOSEObjectType(ENTITY_STATEMENT_TYP))
                    .build(),
                claims,
            )
        jwt.sign(ECDSASigner(federation.federationKey))
        return jwt.serialize()
    }

    private fun metadata(
        config: RelyingPartyConfiguration,
        federation: RpFederationConfig,
        entityId: String,
    ): Map<String, Any> =
        mapOf(
            "federation_entity" to
                buildMap {
                    put("organization_name", federation.organizationName)
                    put("homepage_uri", entityId)
                    put("contacts", federation.contacts)
                    federation.policyUri?.let { put("policy_uri", it) }
                    federation.logoUri?.let { put("logo_uri", it) }
                    federation.tosUri?.let { put("tos_uri", it) }
                },
            "openid_credential_verifier" to
                mapOf(
                    "application_type" to "web",
                    "client_id" to entityId,
                    "client_name" to federation.organizationName,
                    // These lists, and redirect_uris, hold BASES: every URI actually sent
                    // appends the transaction id (and, for the redirect, the response code).
                    // A wallet comparing them by equality would refuse this relying party;
                    // one comparing by prefix accepts it. Neither has been observed against
                    // a real federation: see the known gaps in docs/note-divergenze.md.
                    "request_uris" to listOf(config.endpoints.requestUriBase),
                    "response_uris" to listOf(config.endpoints.responseUriBase),
                    "vp_formats_supported" to verifierFormats(),
                    // The older name, which the production trust anchor's policy still marks
                    // essential: both, until the policy catches up.
                    "vp_formats" to verifierFormats(),
                    "authorization_encrypted_response_alg" to RESPONSE_ENCRYPTION_ALG,
                    "authorization_encrypted_response_enc" to RESPONSE_ENCRYPTION_ENC,
                    "encrypted_response_enc_values_supported" to ACCEPTED_RESPONSE_ENCS,
                    // Essential in the same policy, as a string. Under JARM it asks the wallet
                    // to sign the response and nest the JWS in the JWE: the response endpoint
                    // reads that form as well as a plain response object.
                    "authorization_signed_response_alg" to SIGNED_RESPONSE_ALG,
                    // The static encryption key only when the RP accepts it: publishing a key the
                    // response endpoint then refuses would deny every wallet that used it. The
                    // request object publishes each transaction's own key instead.
                    "jwks" to
                        mapOf(
                            "keys" to
                                listOfNotNull(
                                    // Published with its use and alg, as the encryption key is:
                                    // a key without `use` is a key for anything.
                                    publishedJwk(config.keys.requestSigningKey)
                                        .keyUse(KeyUse.SIGNATURE)
                                        .algorithm(JWSAlgorithm.ES256)
                                        .build()
                                        .toJSONObject(),
                                    config.keys.responseEncryptionKey?.let { publicEncryptionJwk(it).toJSONObject() },
                                ),
                        ),
                ) + redirectUrisOf(config),
        )

    /**
     * IT-Wallet 1.4.6 WP_094a: a same-device `redirect_uri` MUST be one the RP's trust chain
     * attests, and the chain's `openid_credential_verifier` metadata is where a wallet looks.
     * Before the fourth internal review it was never published, so a wallet applying the rule
     * refused to send the holder back.
     *
     * Only the same-device callback base is published. A cross-device-only RP has no redirect
     * and publishes an empty list: the production anchor's policy marks `redirect_uris`
     * essential, so the parameter is there, and it attests no redirect, since none exists.
     */
    private fun redirectUrisOf(config: RelyingPartyConfiguration): Map<String, Any> =
        mapOf("redirect_uris" to listOfNotNull(config.endpoints.sameDeviceCallbackBase))

    private const val SIGNED_RESPONSE_ALG = "ES256"

    private fun verifierFormats(): Map<String, Any> =
        mapOf(
            "dc+sd-jwt" to
                mapOf(
                    "sd-jwt_alg_values" to SUPPORTED_SD_JWT_ALGS,
                    "kb-jwt_alg_values" to SUPPORTED_KB_JWT_ALGS,
                ),
        )

    private fun publicJwks(key: ECKey): Map<String, Any> =
        mapOf("keys" to listOf(publishedJwk(key).build().toJSONObject()))

    const val ENTITY_STATEMENT_TYP = "entity-statement+jwt"
    const val WELL_KNOWN_PATH = "/.well-known/openid-federation"
    const val MEDIA_TYPE = "application/entity-statement+jwt"
}
