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

import com.nimbusds.jose.jwk.JWK

/**
 * Decides whether the issuer of a credential is trusted and, if so, with which keys.
 *
 * The OpenID Federation implementation for the IT-Wallet profile is
 * `FederationTrustEvaluator` in `verifier-trust-itwallet`; a static evaluator pinning known
 * keys is a legitimate choice for tests and closed deployments.
 */
fun interface TrustEvaluator {
    /**
     * Returns whether the issuer described by [issuerChain] is trusted.
     *
     * Must not throw: an unreachable federation endpoint, a broken chain or a malformed
     * statement are all [TrustDecision.Untrusted], because from the caller's side they are
     * the same answer — this credential cannot be accepted right now.
     */
    fun evaluate(issuerChain: IssuerTrustInput): TrustDecision
}

/** What a credential exposes about its issuer before any signature check. */
data class IssuerTrustInput(
    /** The `iss` claim of the issuer-signed JWT, if parseable. */
    val issuer: String?,
    /** The `kid` JWS header parameter, if present. */
    val keyId: String?,
    /**
     * The `x5c` JWS header chain, or the `x5chain` COSE header of an mdoc: base64-encoded DER
     * certificates, the signer's first and each followed by the one that certifies it, as the
     * credential carries them: nothing here has checked them, their order included.
     */
    val certificateChain: List<String>,
    /**
     * The `trust_chain` JWS header parameter (OpenID Federation, IT-Wallet offline
     * scenarios): entity statements from the leaf to the trust anchor, if present.
     */
    val trustChain: List<String> = emptyList(),
    /**
     * The format of the credential that asks, set by the verifier that read it.
     *
     * An evaluator whose rule holds for one format only answers [TrustDecision.Untrusted] to
     * the others: the certificates of an mdoc name its issuer, while those of an SD-JWT VC
     * must also be tied to its `iss`.
     */
    val format: CredentialFormat = CredentialFormat.SD_JWT_VC,
)

/** The credential formats an issuer can be asked about. */
enum class CredentialFormat {
    /** An SD-JWT VC, signed as a JWT. */
    SD_JWT_VC,

    /** An mdoc (ISO/IEC 18013-5), signed as COSE. */
    MDOC,
}

/** The verdict on an issuer. */
sealed interface TrustDecision {
    /**
     * The issuer is trusted; its signature must verify against one of [issuerKeys].
     *
     * These are the credential SIGNING keys, which are not necessarily the federation keys
     * that signed the entity statements: for the IT-Wallet profile they come from the
     * issuer's `openid_credential_issuer` metadata after the superiors' `metadata_policy`
     * has been applied, so a superior can restrict what the leaf advertises.
     */
    data class Trusted(
        val issuerKeys: List<JWK>,
        /**
         * The credential types (`vct` values, or document types for an mdoc) this issuer is
         * authorised to issue, as the trust framework states them — for the IT-Wallet profile,
         * the `vct` of every SD-JWT entry in the issuer's resolved
         * `credential_configurations_supported`.
         *
         * Null means the evaluator does not restrict types: the right answer for a static
         * evaluator pinning the keys of one known issuer, the wrong one for a federation,
         * where any member can publish signing keys. The verifier rejects a credential
         * whose type is not in a non-null set as [RejectionReason.UNTRUSTED_ISSUER]; an
         * empty set therefore authorises nothing.
         */
        val credentialTypes: Set<String>? = null,
    ) : TrustDecision

    /**
     * The issuer is not trusted, or trust could not be established.
     *
     * [reason] is diagnostic detail, not a log-only string: the library's verifiers
     * pass it on as the `detail` of [VerificationResult.Rejected], so it travels with the
     * result and is logged. On the way it is cut to 200 characters and its control
     * characters and line separators are replaced — no evaluator can forge log lines or
     * flood a log through it — but nothing else is changed. The Spring endpoint keeps this
     * text and the reason code server-side, in the log, and answers the wallet with one
     * fixed phrase per status; any other caller holding a [VerificationResult] can read it.
     * Make it a fixed phrase: never a value taken from the credential or from a fetched
     * document, which were written by someone else.
     */
    data class Untrusted(
        val reason: String? = null,
    ) : TrustDecision
}
