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

import com.nimbusds.jose.JWEAlgorithm
import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.jwk.Curve
import com.nimbusds.jose.jwk.ECKey
import com.nimbusds.jose.jwk.KeyOperation
import com.nimbusds.jose.jwk.KeyUse
import dev.zilath.verifier.core.StatusChecker
import dev.zilath.verifier.core.TrustEvaluator
import java.net.URI
import java.time.Duration

/**
 * The public endpoints the wallet interacts with, without trailing slash.
 *
 * Each is an `https` URL (the scheme in any case) with a host and no user information, query or
 * fragment. The host is a name, which may contain `_`, or an IP address. A port, when given, is
 * between 1 and 65535. A path is fine if it does not end in a slash and has no empty, `.` or
 * `..` segment (`%2E` counts as a dot): a wallet or a proxy would normalize it, and the address
 * reached would no longer be the one announced.
 *
 * Plain `http` is taken for the loopback hosts `localhost`, `127.0.0.1` and `[::1]` only, so
 * that local development needs no TLS terminator: elsewhere the request, the response and the
 * response code would travel over a connection that others can read and change.
 *
 * A private-use scheme such as `myapp://` is refused, for [sameDeviceCallbackBase] too: any app
 * can register the same scheme, receive the `response_code` and read the outcome with it. A
 * native app uses an `https` link it has claimed (Android App Links, iOS Universal Links).
 *
 * Anything else throws [IllegalArgumentException].
 */
data class RpEndpoints(
    /** Base of the request object endpoint: the transaction id is appended as a path segment. */
    val requestUriBase: String,
    /** Base of the wallet response endpoint: the transaction id is appended as a path segment. */
    val responseUriBase: String,
    /**
     * Where the same-device flow brings the user back (`?response_code=...` is
     * appended), and the `redirect_uris` the federation entity configuration attests. Null
     * when the RP offers the cross-device flow only — and then the entity configuration
     * publishes an empty `redirect_uris`.
     */
    val sameDeviceCallbackBase: String? = null,
    /**
     * Whether the request endpoint also answers POST, with the wallet's `wallet_metadata`
     * and `wallet_nonce` (OpenID4VP 1.0 §5.10, which IT-Wallet 1.4.6 recommends): the QR
     * payload and the same-device link then say `request_uri_method=post`. Set it only when
     * the endpoint serves [VerificationFlow.requestJwtFor] with the wallet nonce on POST, as
     * the Spring starter's does; GET is always served.
     */
    val requestUriMethodPost: Boolean = false,
) {
    init {
        requireEndpoint("requestUriBase", requestUriBase)
        requireEndpoint("responseUriBase", responseUriBase)
        sameDeviceCallbackBase?.let { requireEndpoint("sameDeviceCallbackBase", it) }
    }

    private fun requireEndpoint(
        name: String,
        url: String,
    ) {
        val uri = httpsOrLoopbackUri(url, anyHostName = true)
        val plain =
            uri != null &&
                listOf(uri.rawUserInfo, uri.rawQuery, uri.rawFragment).all { it == null } &&
                isNormalizedPath(uri.rawPath)
        require(plain && !url.endsWith("/")) {
            "$name must be an https URL with a host (plain http for a loopback host only) and a " +
                "normalized path, with no user, query, fragment or final slash"
        }
    }
}

/**
 * [url] parsed, when it is an `https` URL with a host and no impossible port, or a plain `http`
 * one for the exact loopback hosts, parsed and not prefix-matched ("http://localhost.evil" must
 * not pass); null otherwise. The scheme and the host are compared without regard to case.
 *
 * With [anyHostName], an `https` host `java.net.URI` does not take for one, such as
 * `my_app.example`, is accepted too: the returned URI then has a null `host`.
 */
internal fun httpsOrLoopbackUri(
    url: String,
    anyHostName: Boolean = false,
): URI? =
    runCatching { URI(url) }.getOrNull()?.takeIf { uri ->
        val host = uri.host
        val https = uri.scheme.equals("https", ignoreCase = true)
        when {
            host == null -> anyHostName && https && isHostNameAuthority(uri.rawAuthority)
            uri.port != -1 && uri.port !in PORTS -> false
            else -> https || uri.scheme.equals("http", ignoreCase = true) && host.lowercase() in LOOPBACK_HOSTS
        }
    }

/** Whether [authority] is a host name, `_` included, with at most a valid port: no user information. */
private fun isHostNameAuthority(authority: String?): Boolean {
    val match = authority?.let(HOST_NAME_AUTHORITY::matchEntire)
    val port = match?.groups?.get(1)
    return match != null && (port == null || port.value.toInt() in PORTS)
}

/** Whether normalizing [rawPath] would leave its segments as they are. */
private fun isNormalizedPath(rawPath: String): Boolean =
    rawPath
        .split("/")
        .drop(1)
        .map { it.replace("%2e", ".", ignoreCase = true) }
        .none { it in UNNORMALIZED_SEGMENTS }

private val LOOPBACK_HOSTS = setOf("localhost", "127.0.0.1", "[::1]")
private const val HIGHEST_PORT = 65_535
private val PORTS = 1..HIGHEST_PORT
private val HOST_NAME_AUTHORITY = Regex("[A-Za-z0-9._-]+(?::([0-9]{1,5}))?")
private val UNNORMALIZED_SEGMENTS = setOf("", ".", "..")

/**
 * A key's `key_ops` (RFC 7517 §4.3), when it has one, must allow what the key is for: one of
 * [needed]. Publishing drops the member, see [publishedJwk].
 */
internal fun requireKeyOperations(
    name: String,
    key: ECKey,
    vararg needed: KeyOperation,
) {
    val operations = key.keyOperations ?: return
    require(needed.any { it in operations }) {
        "$name key_ops must include ${needed.joinToString(" or ") { it.identifier() }}"
    }
}

/**
 * The public half of [key] to publish, without `key_ops`: it describes what the private half
 * may do, and on a public key it stops an importer that honours it (WebCrypto) from verifying
 * or agreeing with it, and contradicts the `use` added here.
 */
internal fun publishedJwk(key: ECKey): ECKey.Builder = ECKey.Builder(key.toPublicJWK()).keyOperations(null)

/**
 * The relying party's long-lived keys. They carry PRIVATE material, so an instance must
 * never be logged or serialized — [toString] is overridden to print only the kids, and that
 * override is a safety measure, not a formatting choice.
 */
data class RpKeys(
    /** EC P-256 key (with kid) signing the request objects. */
    val requestSigningKey: ECKey,
    /**
     * An OPTIONAL long-lived EC P-256 key (with kid) for responses (`direct_post.jwt`).
     *
     * Every transaction gets an encryption key of its own, and the request object publishes
     * only that one (IT-Wallet 1.4.6 WP_092 recommends ephemeral keys; under the
     * `openid_federation` prefix `client_metadata.jwks` is exactly the place for keys
     * specific to one request). Its private half lives with the transaction and leaves the
     * store when the first response arrives or, for a transaction nobody answers, after its
     * expiry as [Transaction.responseEncryptionKey] describes, so a response captured today
     * cannot be decrypted with a key stolen tomorrow. Before the fourth internal review this
     * one key encrypted every response of the RP's life.
     *
     * Setting this key is the opt-in to a FALLBACK: it is published in the federation entity
     * configuration and a response encrypted to it is accepted, for wallets that encrypt to
     * the key resolved from the federation rather than the one in the request. Leave it null
     * unless such a wallet has to be served.
     */
    val responseEncryptionKey: ECKey? = null,
) {
    init {
        requireProfileKey("requestSigningKey", requestSigningKey)
        // A key marked for one purpose is not used for the other (RFC 7517 §4.2, §4.4).
        require(
            requestSigningKey.keyUse in setOf(null, KeyUse.SIGNATURE),
        ) { "requestSigningKey must not be marked use=enc" }
        require(
            requestSigningKey.algorithm in setOf(null, JWSAlgorithm.ES256),
        ) { "requestSigningKey must be for ES256" }
        requireKeyOperations("requestSigningKey", requestSigningKey, KeyOperation.SIGN)
        responseEncryptionKey?.let { encryption ->
            requireProfileKey("responseEncryptionKey", encryption)
            require(encryption.keyUse in setOf(null, KeyUse.ENCRYPTION)) {
                "responseEncryptionKey must not be marked use=sig"
            }
            require(encryption.algorithm in setOf(null, JWEAlgorithm.ECDH_ES)) {
                "responseEncryptionKey must be for ECDH-ES"
            }
            requireKeyOperations(
                "responseEncryptionKey",
                encryption,
                KeyOperation.DERIVE_KEY,
                KeyOperation.DERIVE_BITS,
            )
        }
        // The fourth internal review found nothing comparing the two: the same key for both
        // jobs, or two keys under one kid — which the wallet uses to pick one (RFC 7517
        // §4.5) — passed, and the entity configuration then published two keys as "enc".
        requireDistinctKeys(listOfNotNull(requestSigningKey, responseEncryptionKey))
    }

    private fun requireProfileKey(
        name: String,
        key: ECKey,
    ) {
        require(key.isPrivate) { "$name must contain private key material" }
        require(key.curve == Curve.P_256) { "$name must be a P-256 key (IT-Wallet profile)" }
        require(!key.keyID.isNullOrBlank()) { "$name must carry a kid (used in the JAR header)" }
    }

    /** Nimbus keys serialize their private parameters: never let them reach a log. */
    override fun toString(): String =
        "RpKeys(requestSigningKey=kid:${requestSigningKey.keyID}, " +
            "responseEncryptionKey=${responseEncryptionKey?.let { "kid:${it.keyID}" } ?: "none"})"
}

/**
 * Everything one relying party is: who it says it is, where wallets reach it, what it
 * signs and decrypts with, and whom it trusts.
 *
 * Safe to share across transactions — the per-transaction state lives in the
 * [TransactionStore]. Its `init` block enforces the coherence rules that would otherwise
 * surface as unexplained wallet failures at runtime, so an invalid configuration fails at
 * construction rather than at the first presentation.
 *
 * One caveat on immutability: the list properties of [RpFederationConfig]
 * (`authorityHints`, `contacts`, `trustChain`) are held by reference, NOT defensively
 * copied. Mutating a list you passed in changes what later JARs and entity configurations
 * are built from, and the `init` validation will not run again. Pass lists you do not keep
 * a handle on.
 */
data class RelyingPartyConfiguration(
    /** The RP identifier: also the audience the key binding JWT must be addressed to. */
    val clientId: String,
    val endpoints: RpEndpoints,
    val keys: RpKeys,
    val trustEvaluator: TrustEvaluator,
    val statusChecker: StatusChecker,
    /** URI scheme of the QR payload; IT-Wallet accepts `openid4vp://` and `haip-vp://`. */
    val walletAuthorizationScheme: String = DEFAULT_SCHEME,
    /**
     * How long a transaction lives: the request object's `exp`, the window in which its id
     * accepts a response, and the bound on the disclosed claims and the private encryption
     * key. From it on no read returns them; they leave the store at the flow's next call on
     * the transaction or the store's own redaction, within 30 seconds with the in-memory
     * store (see [Transaction] for the whole rule). At most [MAX_TIME_TO_LIVE].
     */
    val transactionTimeToLive: Duration = DEFAULT_TIME_TO_LIVE,
    /** The wallet profile in force; the Italian IT-Wallet profile is the default. */
    val profile: WalletProfile = ItWalletProfile,
    /**
     * Federation-side identity: required for the `openid_federation:` client
     * id scheme — entity configuration endpoint, onboarding, JAR `trust_chain` header.
     * Absent for the `x509_hash` scheme.
     */
    val federation: RpFederationConfig? = null,
    /**
     * The largest wallet response body, in characters, the flow will decode. Above it the
     * response is rejected as malformed before any decoding or decryption. The default,
     * [DEFAULT_MAX_WALLET_RESPONSE_LENGTH], is several times a realistic worst case; a servlet
     * container may cut the body earlier (Tomcat's form limit is 2 MiB, Jetty's 200 000
     * bytes), and that limit must stay above this one or holders are refused there.
     */
    val maxWalletResponseLength: Int = DEFAULT_MAX_WALLET_RESPONSE_LENGTH,
) {
    init {
        require(clientId.isNotBlank()) { "clientId must not be blank" }
        require(maxWalletResponseLength > 0) { "maxWalletResponseLength must be positive" }
        requireValidTimeToLive(transactionTimeToLive)
        // The federation key signs entity statements and nothing else: sharing it with the
        // request signer would leave only `typ` telling a request object from a statement.
        federation?.let {
            requireDistinctKeys(listOfNotNull(keys.requestSigningKey, keys.responseEncryptionKey, it.federationKey))
        }
        // Under the openid_federation scheme the wallet resolves us through the trust
        // chain and checks client_id against our entity configuration `sub` (WP_086):
        // a config without federation identity, or with a mismatched one, can never work.
        if (clientId.startsWith(OPENID_FEDERATION_PREFIX)) {
            requireNotNull(federation) {
                "the openid_federation client id scheme requires a federation configuration"
            }
            require(clientId.removePrefix(OPENID_FEDERATION_PREFIX) == federation.entityId) {
                "client_id and federation entityId must agree under the openid_federation scheme"
            }
        }
        // Under the x509_hash scheme the wallet takes the client id for the hash of the leaf
        // certificate in the request object's x5c header, and verifies the request with that
        // certificate's key (OpenID4VP 1.0 §5.9.3; IT-Wallet 1.4.6 makes x5c mandatory with
        // this prefix). A signing key without a chain, or a client id hashing another
        // certificate, can never work, and the fourth internal review found nothing saying
        // so before the first wallet did. That the leaf certifies the signing key itself,
        // Nimbus checks when the key is built or parsed.
        if (clientId.startsWith(X509_HASH_PREFIX)) {
            val leaf =
                requireNotNull(keys.requestSigningKey.x509CertChain?.firstOrNull()) {
                    "the x509_hash client id scheme requires an x5c certificate chain on the request signing key"
                }
            require(clientId.removePrefix(X509_HASH_PREFIX) == x509HashOf(leaf)) {
                "the x509_hash client id must be the hash of the request signing key's leaf certificate"
            }
        }
    }

    companion object {
        const val DEFAULT_SCHEME = "openid4vp://"
        val DEFAULT_TIME_TO_LIVE: Duration = Duration.ofMinutes(5)

        /**
         * The longest accepted [transactionTimeToLive]. A presentation takes the holder
         * minutes, not hours; an hour leaves room for a slow checkout without letting a
         * transaction outlive the visit it belongs to.
         */
        val MAX_TIME_TO_LIVE: Duration = Duration.ofHours(1)

        /**
         * 1 MiB. Not the "few KiB" an SD-JWT VC with a key binding usually weighs: a disclosed
         * portrait adds tens of KB, base64url-encoded again inside the response JWE, and
         * refusing a genuine holder's response for its size would be the worse failure.
         * Whatever this limit says, an issuer JWT header, embedded `trust_chain` included, is
         * refused over 20,000 decoded characters (SECURITY.md, Production readiness).
         */
        const val DEFAULT_MAX_WALLET_RESPONSE_LENGTH: Int = 1024 * 1024
    }
}

/** Holds a transaction time to live between zero and [RelyingPartyConfiguration.MAX_TIME_TO_LIVE]. */
internal fun requireValidTimeToLive(transactionTimeToLive: Duration) {
    require(transactionTimeToLive > Duration.ZERO) {
        "transactionTimeToLive must be positive: zero or less expires every transaction as it is created"
    }
    // The fourth internal review found no upper bound: Duration.ofSeconds(Long.MAX_VALUE)
    // passed here and overflowed in createdAt + ttl at the first request object, as a
    // runtime failure instead of a startup one. A merely large value is no better: the
    // request object's exp, the window in which a leaked QR or transaction id stays
    // usable and the time the disclosed claims are kept all follow this one number.
    val longest = RelyingPartyConfiguration.MAX_TIME_TO_LIVE
    require(transactionTimeToLive <= longest) {
        "transactionTimeToLive must not exceed $longest: the request object expiry, the " +
            "window in which a transaction id is usable and the retention of the disclosed claims all follow it"
    }
}

/** Distinct keys under distinct kids: one key, one purpose, one name (RFC 7517 §4.5). */
internal fun requireDistinctKeys(keys: List<ECKey>) {
    require(keys.map { it.computeThumbprint() }.toSet().size == keys.size) {
        "the relying party keys must be distinct: one key per purpose"
    }
    require(keys.map { it.keyID }.toSet().size == keys.size) { "the relying party keys must carry distinct kids" }
}
