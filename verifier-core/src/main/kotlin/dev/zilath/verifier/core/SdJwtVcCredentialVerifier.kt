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

import com.nimbusds.jose.JWSHeader
import com.nimbusds.jose.jwk.JWK
import com.nimbusds.jwt.JWTClaimsSet
import com.nimbusds.jwt.SignedJWT
import eu.europa.ec.eudi.sdjwt.NimbusSdJwtOps
import eu.europa.ec.eudi.sdjwt.SdJwtAndKbJwt
import kotlinx.coroutines.runBlocking
import java.time.Duration

/**
 * Rejects a JWT whose `typ` header contradicts what it is being used as.
 *
 * Deliberately lenient about ABSENCE. The specification requires `typ`, but our own test
 * vectors do not set it and there is no evidence yet about what the production IT-Wallet
 * issuer emits — and on this project rejecting a genuine credential is as bad as accepting
 * a forged one. Checking only what is present costs no false rejection and still stops the
 * cheap version of the attack: presenting some other JWT that the issuer signed with the
 * same key, which will normally carry a `typ` of its own.
 */
@OptIn(InternalZilathApi::class)
private fun checkTypIfPresent(
    header: JWSHeader,
    accepted: Set<String>,
    reason: RejectionReason,
) {
    val typ = header.type?.toString() ?: return
    if (accepted.none { mediaTypeMatches(typ, it) }) reject(reason, "unexpected typ header")
}

/**
 * Rejects an issuer JWT or a key binding JWT signed with an algorithm outside the list
 * IT-Wallet 1.4.7 gives ([ACCEPTED_JWS_ALGORITHMS], test ATT-004), before the signature is
 * tried and before the [TrustEvaluator] is asked: evaluating trust can mean fetching a
 * federation chain over the network, and a credential that will be refused whatever that
 * answers is not worth a fetch. The signature check refuses these algorithms too, whatever
 * the key; this is what lets the rejection say why, where "does not verify" would send an
 * operator looking for a forgery in a signature that is valid. The `detail` is a fixed
 * phrase: the `alg` is read from the credential and a rejection's `detail` reaches the log.
 *
 * A key binding JWT that does not parse here is left to the EUDI library, which reports it
 * as it always did.
 */
@OptIn(InternalZilathApi::class)
private fun checkSignatureAlgorithms(
    issuerJwt: SignedJWT,
    compact: String,
) {
    if (!isAcceptedJwsAlgorithm(issuerJwt.header.algorithm)) {
        reject(RejectionReason.INVALID_ISSUER_SIGNATURE, "issuer signature algorithm is not accepted")
    }
    val keyBindingJwt = runCatching { SignedJWT.parse(compact.substringAfterLast(TILDE)) }.getOrNull()
    if (keyBindingJwt != null && !isAcceptedJwsAlgorithm(keyBindingJwt.header.algorithm)) {
        reject(RejectionReason.INVALID_KEY_BINDING, "key binding signature algorithm is not accepted")
    }
}

/**
 * Verifies SD-JWT VC presentations (issuer JWT + selective disclosures + key binding JWT)
 * against the full set of checks required for a presentation to be accepted, in this
 * order: size limits before anything is parsed ([PresentationLimits]); the signature
 * algorithms of the issuer JWT and the key binding JWT, which must be on IT-Wallet's list
 * ([checkSignatureAlgorithms]) and are read before the [TrustEvaluator] can cost a fetch; the
 * issuer trusted by the [TrustEvaluator]; issuer signature, disclosure integrity, and the
 * key binding's signature with the `cnf` key and its `sd_hash` (these three in the EUDI
 * library); disclosure names, and no top-level envelope claim behind a disclosure; the
 * issuer's authorisation for the type and the type requested; temporal validity against the
 * injected clock; the key binding's `typ`, audience, nonce, freshness and dates; the depth of
 * the credential as it will be recreated, the disclosures applied, and every envelope claim
 * kept in plaintext at any depth; the claims the request asked
 * for ([VerificationContext.requestedClaims]); revocation via [StatusChecker]. What a
 * verified presentation hands over is an allowlist: see [VerificationResult.Verified].
 *
 * Cryptography and SD-JWT processing are delegated to Nimbus JOSE+JWT and the
 * EUDI `eudi-lib-jvm-sdjwt-kt` library; this class only orchestrates and maps
 * failures to stable [RejectionReason]s.
 */

class SdJwtVcCredentialVerifier : CredentialVerifier {
    override fun verify(
        presentation: RawPresentation,
        ctx: VerificationContext,
    ): VerificationResult =
        try {
            when (presentation) {
                is RawPresentation.SdJwtVcPresentation -> doVerify(presentation.compactSerialization, ctx)
                is RawPresentation.MdocPresentation ->
                    reject(RejectionReason.UNSUPPORTED_FORMAT, "presentation is an mdoc, not an SD-JWT VC")
            }
        } catch (rejection: SdJwtRejection) {
            VerificationResult.Rejected(rejection.reason, rejection.detail)
        }

    private fun doVerify(
        compact: String,
        ctx: VerificationContext,
    ): VerificationResult.Verified {
        checkPresentationLimits(compact, ctx.presentationLimits)
        val issuerJwt = parseIssuerJwt(compact)
        checkTypIfPresent(issuerJwt.header, ISSUER_JWT_TYPS, RejectionReason.UNSUPPORTED_FORMAT)
        checkSignatureAlgorithms(issuerJwt, compact)
        val trusted = trustedIssuer(issuerJwt, ctx)
        val issuerKeys = trusted.issuerKeys
        val verified = verifyWithEudiLibrary(compact, issuerKeys)
        checkDisclosureNames(verified.sdJwt.disclosures)
        val signed = signedClaimsOf(verified.sdJwt)
        checkEnvelopeNotDisclosed(signed)
        // Everything the signed payload and the key binding can refuse, before the claims are
        // recreated: that is the costly step, and it is not spent on a presentation refused anyway.
        val issuerClaims = verified.sdJwt.jwt.jwtClaimsSet
        checkIssuerAuthorisedForType(issuerClaims, trusted)
        checkCredentialType(issuerClaims, ctx)
        checkTemporalValidity(verified.sdJwt.jwt, ctx)
        checkTypIfPresent(verified.keyBindingJwt.header, KEY_BINDING_TYPS, RejectionReason.INVALID_KEY_BINDING)
        checkKeyBinding(verified.keyBindingJwt, ctx)
        checkNoRepeatedDigest(signed)
        checkRecreatedDepth(signed)
        val recreated = recreateClaimsOf(verified.sdJwt, signed)
        checkEnvelopeIsPlaintext(recreated)
        // Before the status check: a presentation that does not answer the request is
        // refused without a fetch on its behalf.
        val claims = outcomeClaims(recreated, ctx.requestedClaims)
        checkStatus(issuerClaims, issuerKeys, ctx)
        return VerificationResult.Verified(DisclosedClaims(claims))
    }

    /**
     * The evaluator's reason becomes the rejection's `detail`, the one `detail` this class
     * does not write itself; it goes through [boundedPrintable] here, at the sink, so that
     * every [TrustEvaluator] is covered, not only the ones that already behave.
     */
    @OptIn(InternalZilathApi::class)
    private fun trustedIssuer(
        issuerJwt: SignedJWT,
        ctx: VerificationContext,
    ): TrustDecision.Trusted =
        when (val decision = ctx.trustEvaluator.evaluate(trustInputOf(issuerJwt))) {
            is TrustDecision.Trusted ->
                decision.also {
                    if (it.issuerKeys.isEmpty()) reject(RejectionReason.UNTRUSTED_ISSUER, "no trusted issuer keys")
                }
            is TrustDecision.Untrusted ->
                reject(
                    RejectionReason.UNTRUSTED_ISSUER,
                    decision.reason?.let(::boundedPrintable),
                )
        }

    private fun verifyWithEudiLibrary(
        compact: String,
        issuerKeys: List<com.nimbusds.jose.jwk.JWK>,
    ): SdJwtAndKbJwt<SignedJWT> =
        runBlocking {
            NimbusSdJwtOps.verify(issuerSignatureVerifier(issuerKeys), holderKeyBindingVerifier(), compact)
        }.getOrElse { failure -> throw rejectionOf(failure) }

    /**
     * The credential must be of the type that was asked for.
     *
     * The wallet chooses which credential to present, so without this a holder — or a
     * malicious wallet — can answer a request for one credential with a different one from
     * the same trusted issuer, and the library would report it verified. "Verified" has to
     * mean "verified the thing you asked for".
     *
     * No expected types configured means no check: a caller building its own DCQL query
     * that does not constrain `vct_values` gets the old behaviour rather than a surprise
     * rejection.
     */
    private fun checkCredentialType(
        issuerClaims: JWTClaimsSet,
        ctx: VerificationContext,
    ) {
        if (ctx.expectedVcts.isEmpty()) return
        val vct = runCatching { issuerClaims.getStringClaim("vct") }.getOrNull()
        if (vct == null || vct !in ctx.expectedVcts) {
            reject(RejectionReason.UNSUPPORTED_FORMAT, "credential type is not the one requested")
        }
    }

    /**
     * `exp` is required and must be a plausible date; `nbf` is checked when present. Both are
     * read as numbers from the signed payload ([numericDateClaim]), not through Nimbus's
     * `Date`, whose seconds-to-milliseconds conversion wraps around silently.
     *
     * A credential without `exp` used to verify for ever: SD-JWT VC leaves the claim
     * optional, but IT-Wallet 1.4.6 makes it mandatory in the credential data model, and a
     * profile-conformant issuer never omits it. The commoner issuer bug, a timestamp in
     * milliseconds, reads as a year beyond 9999 and is no NumericDate at all; the ceiling
     * refuses whatever else would make a credential outlive its holder — fifty years is far
     * beyond any credential's validity and still short of the absurd.
     *
     * `detail` is retained on the transaction and reaches the application log, so it carries
     * no value taken from the credential — not even a timestamp. The reason code says what
     * failed; the exact instant is the holder's, not the log's.
     */
    @OptIn(InternalZilathApi::class)
    private fun checkTemporalValidity(
        issuerJwt: SignedJWT,
        ctx: VerificationContext,
    ) {
        val now = ctx.clock.instant()
        val payload = issuerJwt.payload.toJSONObject()
        val expiration =
            when (val exp = numericDateClaim(payload, "exp")) {
                NumericDateClaim.Absent -> reject(RejectionReason.MALFORMED, "credential has no exp")
                NumericDateClaim.Invalid -> reject(RejectionReason.MALFORMED, "credential exp is not a plausible date")
                is NumericDateClaim.At -> exp.instant
            }
        if (expiration.isAfter(now.plus(MAX_EXP_AHEAD))) {
            reject(RejectionReason.MALFORMED, "credential exp is not a plausible date")
        }
        if (!expiration.isAfter(now.minus(CLOCK_SKEW))) {
            reject(RejectionReason.EXPIRED, "credential is expired")
        }
        val notBefore =
            when (val nbf = numericDateClaim(payload, "nbf")) {
                NumericDateClaim.Absent -> null
                NumericDateClaim.Invalid -> reject(RejectionReason.MALFORMED, "credential nbf is not a plausible date")
                is NumericDateClaim.At -> nbf.instant
            }
        if (notBefore != null && notBefore.isAfter(now.plus(CLOCK_SKEW))) {
            reject(RejectionReason.NOT_YET_VALID, "credential is not yet valid")
        }
    }

    /**
     * Audience, nonce, freshness and the key binding's own dates. The key binding's signature
     * under the `cnf` key and its `sd_hash` are checked by the EUDI library before this runs
     * (`MustBePresentAndValid`), with the digest `_sd_alg` names, as RFC 9901 §4.3 requires. Zilath used
     * to recompute `sd_hash` in SHA-256 whatever `_sd_alg` said: redundant for SHA-256, and for
     * an issuer using sha-384 or sha-512 a rejection of every genuine presentation, blamed on the
     * wallet (fourth internal review).
     *
     * Exactly one audience. RFC 9901 §4.3 says `aud` MUST be a single string, and IT-Wallet
     * 1.4.6 that it MUST match the relying party's identifier; a list that names us beside
     * someone else was accepted. A one-element array naming us is accepted: Nimbus reads
     * both forms as the same list, and the array names the same single receiver the string
     * would — nothing is bound differently, and refusing it would only turn a wallet's
     * serialisation habit into a denial.
     */
    private fun checkKeyBinding(
        kbJwt: SignedJWT,
        ctx: VerificationContext,
    ) {
        val kbClaims = kbJwt.jwtClaimsSet
        val audience = kbClaims.audience.orEmpty()
        if (audience.size != 1 || audience.single() !in ctx.expectedAudiences) {
            reject(RejectionReason.AUDIENCE_MISMATCH, "key binding not addressed to this verifier")
        }
        val nonce = runCatching { kbClaims.getStringClaim("nonce") }.getOrNull()
        if (nonce != ctx.expectedNonce) {
            reject(RejectionReason.NONCE_MISMATCH, "key binding nonce does not match the transaction")
        }
        checkKeyBindingFreshness(kbJwt, ctx)
        checkKeyBindingDates(kbJwt, ctx)
    }

    /**
     * RFC 9901 §7.3 asks the key binding to be a valid JWT by RFC 7519 too: an `exp` or an
     * `nbf` it carries is held to. The tolerance is [VerificationContext.keyBindingMaxAge],
     * the drift already allowed to the wallet's clock on `iat`, and not the issuer's minute:
     * with that, a wallet running a few minutes slow that sets a short `exp` would be refused.
     * Compared as distances, which no window can overflow.
     */
    @OptIn(InternalZilathApi::class)
    private fun checkKeyBindingDates(
        kbJwt: SignedJWT,
        ctx: VerificationContext,
    ) {
        val now = ctx.clock.instant()
        val payload = kbJwt.payload.toJSONObject()
        when (val exp = numericDateClaim(payload, "exp")) {
            NumericDateClaim.Absent -> Unit
            NumericDateClaim.Invalid ->
                reject(RejectionReason.INVALID_KEY_BINDING, "key binding exp is not a plausible date")
            is NumericDateClaim.At ->
                if (Duration.between(exp.instant, now) > ctx.keyBindingMaxAge) {
                    reject(RejectionReason.INVALID_KEY_BINDING, "key binding is expired")
                }
        }
        when (val nbf = numericDateClaim(payload, "nbf")) {
            NumericDateClaim.Absent -> Unit
            NumericDateClaim.Invalid ->
                reject(RejectionReason.INVALID_KEY_BINDING, "key binding nbf is not a plausible date")
            is NumericDateClaim.At ->
                if (Duration.between(now, nbf.instant) > ctx.keyBindingMaxAge) {
                    reject(RejectionReason.INVALID_KEY_BINDING, "key binding is not yet valid")
                }
        }
    }

    /** An `iat` outside the representable range is, a fortiori, outside the window. */
    @OptIn(InternalZilathApi::class)
    private fun checkKeyBindingFreshness(
        kbJwt: SignedJWT,
        ctx: VerificationContext,
    ) {
        val issuedAt =
            when (val iat = numericDateClaim(kbJwt.payload.toJSONObject(), "iat")) {
                NumericDateClaim.Absent -> reject(RejectionReason.INVALID_KEY_BINDING, "key binding has no iat")
                NumericDateClaim.Invalid ->
                    reject(RejectionReason.INVALID_KEY_BINDING, "key binding iat outside the accepted window")
                is NumericDateClaim.At -> iat.instant
            }
        val distance = Duration.between(issuedAt, ctx.clock.instant()).abs()
        if (distance > ctx.keyBindingMaxAge) {
            reject(RejectionReason.INVALID_KEY_BINDING, "key binding iat outside the accepted window")
        }
    }

    private fun checkStatus(
        issuerClaims: JWTClaimsSet,
        issuerKeys: List<JWK>,
        ctx: VerificationContext,
    ) {
        val statusRef = statusReferenceOf(issuerClaims) ?: return
        val trust = StatusIssuerTrust(issuerClaims.issuer, issuerKeys)
        when (ctx.statusChecker.check(statusRef, trust)) {
            CredentialStatus.VALID -> Unit
            CredentialStatus.REVOKED -> reject(RejectionReason.REVOKED, "credential is revoked")
            CredentialStatus.SUSPENDED -> reject(RejectionReason.SUSPENDED, "credential is suspended")
            CredentialStatus.APPLICATION_SPECIFIC ->
                reject(RejectionReason.STATUS_NOT_VALID, "credential status is not valid")
            CredentialStatus.UNKNOWN ->
                reject(RejectionReason.STATUS_CHECK_FAILED, "credential status could not be determined")
        }
    }

    private companion object {
        /** `dc+sd-jwt` is the current media type; `vc+sd-jwt` is the earlier draft, still in the wild. */
        private val ISSUER_JWT_TYPS = setOf("dc+sd-jwt", "vc+sd-jwt")

        private val KEY_BINDING_TYPS = setOf("kb+jwt")

        /**
         * Tolerance for the ISSUER's clock differing from ours on `exp`/`nbf` — the same
         * minute the status list checker and the trust chain walk already allow. This was
         * the one temporal check in the pipeline with no tolerance at all: the NTP drift
         * the federation code deliberately forgives would have rejected a freshly issued
         * credential here. The key binding freshness check needs none of this — its window
         * is minutes wide and symmetric already.
         */
        private val CLOCK_SKEW: java.time.Duration = java.time.Duration.ofMinutes(1)

        /** See [checkTemporalValidity]: fifty years of 365 days. */
        private val MAX_EXP_AHEAD: Duration = Duration.ofDays(50L * 365)
    }
}
