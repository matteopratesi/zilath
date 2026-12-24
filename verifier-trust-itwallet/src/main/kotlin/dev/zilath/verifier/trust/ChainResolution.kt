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

import dev.zilath.verifier.core.TrustDecision
import java.time.Instant

/*
 * Resolution: which documents make up an issuer's chain, from the federation or, where it
 * does not answer, from what the evaluator already has. [validateChain] decides on each chain
 * that comes together, and one it refuses is not a result.
 */

/**
 * A superior's [statement] about the entity below it, and the [fetchEndpoint] it was fetched from:
 * null for the copy a provided chain carries, taken because the superior did not answer. The
 * [superiorConfiguration] is that superior's own, the one that said where to fetch the statement:
 * null for a carried copy.
 */
internal class Link(
    val statement: EntityStatement,
    val fetchEndpoint: String?,
    val superiorConfiguration: EntityStatement?,
)

/**
 * A chain that has validated: the [leaf]'s configuration, the [links] above it up to the anchor's,
 * and the [decision] they make. Only [validated] builds one.
 */
internal class ValidatedChain(
    val leaf: EntityStatement,
    val isLeafFetched: Boolean,
    val links: List<Link>,
    val decision: TrustDecision.Trusted,
) {
    val statements: List<EntityStatement> get() = listOf(leaf) + links.map { it.statement }

    /** The entities that were asked and did not answer, whose documents here are not today's. */
    val unanswered: List<String>
        get() =
            listOfNotNull(leaf.subject.takeUnless { isLeafFetched }) +
                links.filter { it.fetchEndpoint == null }.map { it.statement.issuer }

    /** Where the entities below the anchor are reached: their ids and their fetch endpoints. */
    val memberUrls: List<String>
        get() =
            listOf(leaf.subject) +
                links.dropLast(1).flatMap { listOfNotNull(it.statement.issuer, it.fetchEndpoint) }
}

/**
 * The chain [leaf] and [links] make for [issuer], once [validateChain] accepts it and every
 * intermediate's configuration fetched on the way verifies; fails as those do.
 */
private fun validated(
    leaf: EntityStatement,
    isLeafFetched: Boolean,
    links: List<Link>,
    issuer: String,
    rules: ChainRules,
): ValidatedChain {
    val statements = listOf(leaf) + links.map { it.statement }
    val decision = validateChain(statements.map { it.serialized }, issuer, rules)
    // The statement above each one is about its issuer. The last is the anchor's, whose
    // configuration was verified before it was used.
    links.zipWithNext { link, above ->
        link.superiorConfiguration?.let {
            requireGenuineIntermediateConfiguration(it, above.statement.federationJwks, rules)
        }
    }
    return ValidatedChain(leaf, isLeafFetched, links, decision)
}

/**
 * Walks from [issuer]'s entity configuration up the `authority_hints` to the configured
 * anchor, collecting the subordinate statements on the way, and validates the chain they make.
 *
 * At each level the superiors are tried one after the other: the anchor when it is listed,
 * then the one [preferredSuperiors] names for that level when it is, then the others as they are
 * listed. One that cannot be asked, that has no statement about the entity, from which no path
 * leads to the anchor, or through which the chain does not validate gives way to the next: an
 * issuer under two superiors that has changed its federation key is attested the new one by
 * one of them before the other. A provided `trust_chain` passes its own path
 * here, so refreshing it asks first for the superiors the issuer chose; the fresh documents still
 * decide, and a superior the entity no longer lists is not asked.
 *
 * When no path makes a valid chain the failure is [NotAsked] if the fetcher refused to ask any
 * superior, otherwise [FederationUnreachable] if any did not answer, since the path might have
 * been there, and otherwise that of the first one tried.
 */
internal fun resolveChain(
    documents: FederationDocuments,
    issuer: String,
    rules: ChainRules,
    preferredSuperiors: List<String> = emptyList(),
): ValidatedChain {
    val leaf = documents.configurationOf(issuer)
    return Climb(documents, rules, leaf, preferredSuperiors).above(leaf, path = listOf(issuer), links = emptyList())
}

private class Climb(
    private val documents: FederationDocuments,
    private val rules: ChainRules,
    private val leaf: EntityStatement,
    private val preferredSuperiors: List<String>,
) {
    private val anchorId = rules.anchor.entityId

    /**
     * The chain that goes from the entity of [configuration], the last of [path], up to the anchor,
     * on top of the [links] that lead to that entity from the leaf.
     */
    fun above(
        configuration: EntityStatement,
        path: List<String>,
        links: List<Link>,
    ): ValidatedChain {
        if (configuration.issuer == anchorId) {
            return validated(leaf, isLeafFetched = true, links, issuer = path.first(), rules)
        }
        if (path.size >= rules.maxChainLength) {
            trustFail("trust chain longer than ${rules.maxChainLength} before reaching the anchor")
        }
        var deadEnd: TrustFailure? = null
        for (superior in superiorsToAsk(configuration, path)) {
            runCatching { through(superior, configuration.subject, path, links) }
                .onSuccess { return it }
                .onFailure { deadEnd = whichToReport(deadEnd, it) }
        }
        throw deadEnd ?: TrustFailure("no authority_hints leading to the trust anchor $anchorId")
    }

    private fun through(
        superior: String,
        subject: String,
        path: List<String>,
        links: List<Link>,
    ): ValidatedChain {
        // Superiors that list one another make a path for every order they come in, however few
        // documents that takes.
        documents.requireTimeLeft()
        val configuration = documents.superiorConfiguration(superior, rules)
        return above(configuration, path + superior, links + documents.linkFrom(configuration, subject))
    }

    /** One of two dead ends, or none: a [latest] failure that no other superior makes good for is thrown. */
    private fun whichToReport(
        earlier: TrustFailure?,
        latest: Throwable,
    ): TrustFailure =
        when {
            latest !is TrustFailure || latest is EvaluationOver || latest is AnchorUnreachable -> throw latest
            earlier == null || weightOf(latest) > weightOf(earlier) -> latest
            else -> earlier
        }

    private fun weightOf(deadEnd: TrustFailure): Int =
        when (deadEnd) {
            is NotAsked -> 2
            is FederationUnreachable -> 1
            else -> 0
        }

    private fun superiorsToAsk(
        configuration: EntityStatement,
        path: List<String>,
    ): List<String> {
        // OID-FED §10.1: an authority hint that leads back to an entity already on the path MUST
        // NOT be used. A provided chain steers this walk, so without it a leaf could lead the
        // refresh round a loop of its own making.
        val hints = configuration.authorityHints.filter { it !in path }
        val first = listOfNotNull(anchorId, preferredSuperiors.getOrNull(path.size - 1)).filter { it in hints }
        // A list of any length comes from a document nobody has verified: no more than could
        // ever be fetched is looked at.
        return (first + hints).distinct().take(MAX_SUPERIORS_PER_ENTITY)
    }
}

/**
 * The refresh of a provided chain along its own path, for when [resolveChain] found the
 * federation unreachable: each superior is asked again for its statement about the entity below
 * it, and one that does not answer is answered for by the copy the chain carries. Any answer
 * that comes back is final: a superior that has withdrawn the entity below it is heard, whatever
 * else could not be reached, and one the fetcher refuses to ask makes the issuer untrusted. What
 * was fetched already is not fetched again. The chain this makes is validated like any other,
 * and there is no other to try.
 *
 * Falling back on the chain as a whole whenever any fetch failed let a withdrawn leaf switch
 * its own revocation off: its well-known URL is its own to make time out, and a fresh
 * configuration of its own naming an unreachable superior did the same. For the same reason the
 * superiors are asked from the anchor down and the leaf last: time is limited, and the leaf's
 * silence must not use up theirs.
 *
 * The leaf's configuration, when its host does not answer, is what [standInFor] says of
 * [remembered] and the carried one.
 *
 * The path is the provided one: a fresh leaf configuration that no longer names the
 * superior the chain goes through makes the chain untrusted rather than sending the walk
 * where the leaf now points, which, again, the leaf would choose.
 */
internal fun refreshAlongProvidedPath(
    documents: FederationDocuments,
    provided: ProvidedChain,
    rules: ChainRules,
    remembered: EntityStatement?,
): ValidatedChain {
    val fromTheAnchorDown =
        provided.subordinates.reversed().map { carried ->
            unlessSilent {
                documents.linkFrom(documents.superiorConfiguration(carried.issuer, rules), carried.subject)
            } ?: Link(carried, fetchEndpoint = null, superiorConfiguration = null)
        }
    val fetchedLeaf = unlessSilent { documents.configurationOf(provided.leaf.subject) }
    return validated(
        leaf = fetchedLeaf ?: standInFor(provided, remembered, rules.clock.instant()),
        isLeafFetched = fetchedLeaf != null,
        links = fromTheAnchorDown.reversed(),
        issuer = provided.leaf.subject,
        rules = rules,
    )
}

/** What [ask] answers, or null when no answer came back; every other failure is final. */
private fun <T : Any> unlessSilent(ask: () -> T): T? =
    runCatching(ask).getOrElse { failure -> if (failure is FederationUnreachable) null else throw failure }

private fun FederationDocuments.superiorConfiguration(
    superior: String,
    rules: ChainRules,
): EntityStatement = if (superior == rules.anchor.entityId) anchorConfiguration() else configurationOf(superior)

/** The statement the entity of [superiorConfiguration] issues about [subject]. */
private fun FederationDocuments.linkFrom(
    superiorConfiguration: EntityStatement,
    subject: String,
): Link {
    val endpoint =
        superiorConfiguration.federationFetchEndpoint
            ?: trustFail("a superior exposes no federation_fetch_endpoint")
    return Link(statementAbout(subject, endpoint), endpoint, superiorConfiguration)
}

/**
 * The configuration that stands in for that of a leaf whose own host does not answer: the
 * [remembered] one, which that host served and a valid chain contained, before the one the
 * credential carries. The carried one may be from before the issuer rotated a compromised
 * credential key out, or the work of another member the anchor also vouches for.
 *
 * It wins when it is the later of the two and the remembered one speaks for it: a federation
 * key listed there signs it, or the chain it comes in goes through a superior listed there. So an
 * issuer that rotated its keys since is still trusted, whichever of the two it changed. With
 * nothing remembered, or something expired, the carried one is all there is.
 */
internal fun standInFor(
    provided: ProvidedChain,
    remembered: EntityStatement?,
    now: Instant,
): EntityStatement =
    when {
        remembered == null || isExpired(remembered, now) -> provided.leaf
        provided.leaf.issuedAt > remembered.issuedAt && speaksFor(remembered, provided) -> provided.leaf
        else -> remembered
    }

private fun speaksFor(
    remembered: EntityStatement,
    provided: ProvidedChain,
): Boolean {
    val carried = provided.leaf.jwt
    return provided.superiors.first() in remembered.authorityHints ||
        verifiesWithAny(carried, remembered.federationJwks.filter { it.keyID == carried.header.keyID })
}

/** As many as one evaluation could fetch the configuration of. */
private const val MAX_SUPERIORS_PER_ENTITY = 12
