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
import com.nimbusds.jwt.SignedJWT
import dev.zilath.verifier.core.InternalZilathApi
import dev.zilath.verifier.core.TrustDecision
import dev.zilath.verifier.core.isAcceptedJwsAlgorithm
import dev.zilath.verifier.core.verifiesWithAnyAcceptableKey
import java.time.Duration
import java.time.Instant

/**
 * Validates a trust chain ordered leaf-first (OID-FED 1.0 §4 and §10.2, IT-Wallet §6.11):
 * its shape, each statement's signature top-down from the out-of-band anchor keys, their
 * temporal validity, and the superiors' directives on the leaf's metadata. Returns the
 * leaf's credential signing keys and the credential types it may issue.
 */
internal fun validateChain(
    chain: List<String>,
    expectedIssuer: String,
    rules: ChainRules,
): TrustDecision.Trusted {
    val statements = parseChain(chain, rules)
    val leaf = statements.first()
    val subordinates = subordinateStatementsOf(statements, expectedIssuer, rules.anchor)
    verifyTopDown(listOf(leaf) + subordinates, rules)
    checkPathAndNamingConstraints(subordinates)
    // metadata_policy: superiors constrain the leaf metadata. The immediate
    // superior's statement metadata overrides the leaf's first, the entity types the
    // constraints do not allow are dropped, then the policies, merged anchor-first, are
    // applied. The credential keys come from the RESOLVED metadata, so a superior can
    // restrict or replace what the leaf advertises.
    val effectiveMetadata =
        withoutDisallowedEntityTypes(MetadataPolicy.overlay(leaf.metadata, subordinates.first().metadata), subordinates)
    val policies = subordinates.asReversed().mapNotNull { it.metadataPolicy }
    val criticalOperators = subordinates.flatMap { it.metadataPolicyCrit }.toSet()
    val resolvedMetadata = MetadataPolicy.resolve(effectiveMetadata, policies, criticalOperators)
    val resolvedIssuer = resolvedMetadata["openid_credential_issuer"] as? Map<*, *>
    return TrustDecision.Trusted(credentialKeysOf(resolvedIssuer), credentialTypesOf(resolvedIssuer))
}

/**
 * Checks every statement's validity window and signature from the anchor down, [statements]
 * being the leaf's configuration and the subordinate ones. The anchor's is verified with the
 * configured keys (§4: obtained out-of-band), and each attests the federation keys of the
 * entity below it, which verify the next.
 */
private fun verifyTopDown(
    statements: List<EntityStatement>,
    rules: ChainRules,
) {
    val now = rules.clock.instant()
    var trustedKeys = rules.anchor.federationKeys
    for (index in statements.indices.reversed()) {
        val statement = statements[index]
        checkValidityWindow(statement, now)
        if (index > 0) checkLifetime(statement, rules.maxStatementLifetime)
        requireAcceptedAlgorithm(statement, "the statement at chain position $index")
        if (!verifiesWithAny(statement.jwt, listOf(keyNamedBy(statement, trustedKeys)))) {
            trustFail("the signature of the statement at chain position $index does not verify")
        }
        // Each statement attests the keys of the entity below it. One that carries none
        // used to inherit its superior's, which means a subordinate with an absent, empty
        // or malformed jwks silently kept the chain going under keys it never held. §3.2
        // requires the claim of every statement.
        val attested =
            statement.federationJwks.ifEmpty {
                trustFail("the statement at chain position $index carries no federation keys")
            }
        // §10.2: the leaf's configuration must also validate with a key of its OWN jwks — the
        // one its kid names — not only with the key its superior attests.
        if (index == 0 && !verifiesWithAny(statement.jwt, listOf(keyNamedBy(statement, attested)))) {
            trustFail("the signature of the statement at chain position 0 does not verify")
        }
        trustedKeys = attested
    }
}

/**
 * The anchor's entity configuration, fetched while resolving a chain online, checked with
 * the configured keys BEFORE its `federation_fetch_endpoint` is used.
 *
 * Those keys are known out-of-band; what is asked of an intermediate's configuration, whose
 * keys are not, is in [requireGenuineIntermediateConfiguration]. The anchor's used to be
 * taken as served: whoever could answer for its well-known URL (a
 * proxying fetcher, an interposed name or certificate) pointed the library at a fetch
 * endpoint of their choosing, and the forgery surfaced only when the statement from there
 * failed to verify, after the request had been made.
 */
internal fun requireGenuineAnchorConfiguration(
    configuration: EntityStatement,
    rules: ChainRules,
) {
    checkValidityWindow(configuration, rules.clock.instant())
    requireAcceptedAlgorithm(configuration, "the trust anchor's entity configuration")
    val key =
        keyNamedBy(
            configuration,
            rules.anchor.federationKeys,
            otherwise = "the trust anchor's entity configuration is signed with a key that is not configured",
        )
    if (!verifiesWithAny(configuration.jwt, listOf(key))) {
        trustFail("the trust anchor's entity configuration does not verify with the configured keys")
    }
}

/**
 * The entity configuration of an intermediate, fetched while resolving a chain. It only says
 * where to ask for statements and who the superiors are: every statement is verified with keys
 * configured or attested from above, whatever it says.
 *
 * Checked here: its validity window and a signature that verifies with the key its `kid` names
 * in its own `jwks`, as OID-FED 1.0 §3.2 asks of an entity configuration, and that the
 * algorithm is an accepted one. Not the keys its superior attests: while the intermediate changes
 * its key, the two sets can differ. It is checked after it has been used, so a chain is accepted
 * only once this holds.
 */
internal fun requireGenuineIntermediateConfiguration(
    configuration: EntityStatement,
    rules: ChainRules,
) {
    try {
        checkValidityWindow(configuration, rules.clock.instant())
        requireAcceptedAlgorithm(configuration, "it")
        val ownKey = keyNamedBy(configuration, configuration.federationJwks)
        if (!verifiesWithAny(configuration.jwt, listOf(ownKey))) {
            trustFail("its signature does not verify with the key its kid names in its own jwks")
        }
    } catch (failure: TrustFailure) {
        trustFail("an intermediate's entity configuration is refused: ${failure.message}")
    }
}

/**
 * OID-FED 1.0 §3: an entity statement "MUST include the kid (Key ID) header parameter",
 * and §3.2: it MUST exactly match the `kid` of a key in the set that verifies it. Every
 * trusted key used to be tried in turn, with no `kid` at all or with one naming a key the
 * set does not have. Harmless while every key in the set is attested by the superior, but a
 * rollover or historical-keys mechanism indexed by `kid` would have inherited the
 * ambiguity; now the statement is verified with the one key its `kid` names. When there is
 * none, the failure is [otherwise].
 */
internal fun keyNamedBy(
    statement: EntityStatement,
    trustedKeys: List<JWK>,
    otherwise: String = "no trusted key matches an entity statement's kid",
): JWK {
    val kid =
        statement.jwt.header.keyID
            ?.takeIf { it.isNotEmpty() } ?: trustFail("an entity statement has no kid")
    return trustedKeys.singleOrNull { it.keyID == kid } ?: trustFail(otherwise)
}

/**
 * A minute of tolerance, the same the status list checker allows. With none, a superior
 * whose clock runs two seconds ahead makes its entire federation untrusted — every
 * credential under it rejected, which on this project means people turned away at a
 * counter for someone else's NTP drift.
 */
private fun checkValidityWindow(
    statement: EntityStatement,
    now: Instant,
) {
    if (now.plus(CLOCK_SKEW).isBefore(statement.issuedAt)) {
        trustFail("an entity statement is not yet valid")
    }
    if (isExpired(statement, now)) {
        trustFail("an entity statement is expired")
    }
}

/** Whether [statement] is past its `exp`, with the same minute of tolerance. */
internal fun isExpired(
    statement: EntityStatement,
    now: Instant,
): Boolean = !now.minus(CLOCK_SKEW).isBefore(statement.expiresAt)

/**
 * IT-Wallet 1.4.6 §6.11.1: a revocation must propagate within 24 hours, so a trust chain
 * must not be valid for longer — and a chain is valid until its earliest statement
 * expires. The cap is what bounds revocation latency: a superior withdraws an entity by no
 * longer serving its statement, and a copy that stays valid for a year keeps the entity
 * trusted for a year wherever the copy is replayed. Subordinate statements only — an entity
 * configuration is the entity's own and the production issuer's lives 365 days.
 *
 * The minute of tolerance `iat` and `exp` are given applies here too: the production anchor's
 * statements last exactly the default, so an `iat` set back a few seconds for a slow clock
 * would otherwise refuse every entity under it.
 */
private fun checkLifetime(
    statement: EntityStatement,
    maxLifetime: Duration,
) {
    if (Duration.between(statement.issuedAt, statement.expiresAt).minus(CLOCK_SKEW) > maxLifetime) {
        trustFail("a subordinate statement is valid for longer than the configured maximum of $maxLifetime")
    }
}

/**
 * Fails the chain unless [statement] is signed with an algorithm IT-Wallet lists (test
 * ATT-004: `ACCEPTED_JWS_ALGORITHMS` in the core). [verifiesWithAny] refuses the others
 * anyway; this says so, where "does not verify" would send an operator looking for a forged
 * signature in a valid one. [what] names the statement by a position or a role, never by a
 * value read from the document.
 */
@OptIn(InternalZilathApi::class)
internal fun requireAcceptedAlgorithm(
    statement: EntityStatement,
    what: String,
) {
    if (!isAcceptedJwsAlgorithm(statement.jwt.header.algorithm)) {
        trustFail("$what is signed with an algorithm that is not accepted")
    }
}

/** Whether [jwt] verifies with one of [keys] that the shared key policy accepts. */
@OptIn(InternalZilathApi::class)
internal fun verifiesWithAny(
    jwt: SignedJWT,
    keys: List<JWK>,
): Boolean = verifiesWithAnyAcceptableKey(jwt, keys)
