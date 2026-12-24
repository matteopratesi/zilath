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
import dev.zilath.verifier.core.InternalZilathApi
import dev.zilath.verifier.core.IssuerTrustInput
import dev.zilath.verifier.core.TrustDecision
import dev.zilath.verifier.core.TrustEvaluator
import java.time.Clock
import java.time.Duration

/**
 * [TrustEvaluator] for the IT-Wallet OpenID Federation profile (spec v1.4.x §6).
 *
 * Trust is anchored to [TrustAnchorConfig]: the anchor entity id and its federation
 * keys, obtained out-of-band.
 *
 * Evaluation order:
 * 1. A `trust_chain` JWS header, when there is one, has its shape and its anchor checked first:
 *    a malformed one is refused without any fetch.
 * 2. The chain is resolved online: the leaf entity configuration from
 *    `{iss}/.well-known/openid-federation`, then subordinate statements walking
 *    `authority_hints` up to the configured anchor, via the injectable [FederationFetcher].
 *    At each level the anchor is asked first when it is listed, then the superior the
 *    `trust_chain` names, then the others in their order: one that does not answer, that the
 *    fetcher refuses to ask, that does not know the entity or that leads nowhere gives way to
 *    the next. A chain is validated as soon as it reaches the anchor, and the superiors through
 *    which it does not validate give way too. The first that does decides. The anchor's own
 *    configuration is verified with the configured keys before its fetch endpoint is used.
 *
 *    So a `trust_chain` is not taken as it is. The header is signed by the issuer at issuance
 *    and never changes, and taking it kept an issuer trusted until its statements expired,
 *    however long ago its superior withdrew it; IT-Wallet 1.4.6 §6.9 and §6.12.1 require the
 *    chain to be verifiable online and refreshed when a connection is available. A statement the
 *    superior no longer serves is a revocation, by that superior: another one the issuer lists,
 *    and the anchor vouches for, may still vouch for it.
 * 3. With `offlineFallback`, a `trust_chain`, and a federation that could not be reached — no
 *    path made a valid chain and one of the entities asked did not answer — the chain is
 *    refreshed along its own path. Each superior on it, from the anchor down, is asked for its
 *    statement about the entity below it, and the leaf last for its configuration. Only a
 *    document that cannot be fetched at all is replaced by the copy the chain carries; an expired
 *    copy is then untrusted. Every answer that comes back is final, including "no such
 *    statement", which only a [FederationDocumentNotFoundException] says: another status counts
 *    as no answer. A withdrawn statement is missed only while the superior that withdrew it
 *    cannot be reached.
 * 4. The refreshed chain is validated by the same rules, and one that does not validate is
 *    untrusted: nothing else is tried.
 *
 * With a `decisionCacheTime`, none of this happens again for an issuer trusted that recently:
 * the decision is given as it was. A `trust_chain` header is still checked for its shape first.
 *
 * An evaluation makes up to 12 fetches — more only when `maxChainLength` is above 6, up to one
 * walk of that length — never two of the same URL, and starts none, nor tries another superior,
 * once `maxEvaluationTime` is over. When either runs out the issuer is untrusted, with
 * `offlineFallback` too: a superior that was not asked is not one that did not answer. The same
 * goes for an interrupted thread, whose interrupt flag stays set, and, when no other superior
 * makes a valid chain, for a fetch the fetcher refused to make (a
 * [dev.zilath.verifier.core.LookupSlotsTakenException] or an
 * [dev.zilath.verifier.core.UnusableUrlException]).
 *
 * With `offlineFallback` the evaluator also remembers the latest configuration each issuer's own
 * host has served in a chain that validated, and when that host does not answer uses it rather than
 * the one the credential carries, which may still list a credential key the issuer has since
 * rotated out. The carried one is used when it is later and the remembered one vouches for it, by
 * a federation key or by a superior it lists, and when nothing is remembered or what was has
 * expired. This memory is the instance's, bounded, and starts empty: keep one evaluator for as
 * long as the application runs. Until an issuer's host has answered it once, a key that issuer
 * rotated out is trusted, while its host does not answer, up to the `exp` of the configuration
 * the credential carries — which has no cap, and is a year away for the production issuer's.
 *
 * One case is refused on purpose. When an issuer changes its federation key and, within the day,
 * neither it nor its superior can be reached, its cards from before the change are untrusted until
 * the superior answers: the statement they carry attests the old key, and the remembered
 * configuration is signed with the new one. Going back to the carried configuration would take
 * back a key the issuer may have changed because it was stolen.
 *
 * Every subordinate statement must be valid for at most `maxStatementLifetime`, 24 hours by
 * default, give or take the minute of clock skew: IT-Wallet 1.4.6 §6.11.1 wants a revocation
 * propagated within 24 hours, so a trust chain must not be valid for longer than that, and a
 * chain expires with its earliest statement. Entity configurations are not capped: the production issuer's lives
 * 365 days.
 *
 * On success the decision carries the keys the issuer signs credentials with: the `jwks`
 * of its `openid_credential_issuer` metadata AFTER applying the `metadata_policy` of the
 * superior statements (merged anchor-first, OID-FED §6.1), but for keys it says are not for
 * signing (`use`, `key_ops`) or were revoked as compromised. There is no fallback: a leaf
 * whose resolved `openid_credential_issuer` metadata advertises no `jwks` is untrusted;
 * federation keys only ever verify entity statements. A policy conflict or violation
 * fails the evaluation. The decision also names the credential types the issuer may
 * issue ([TrustDecision.Trusted.credentialTypes]): the `vct` of every SD-JWT entry in the
 * same resolved metadata's `credential_configurations_supported` — none, and so no type at
 * all, when the section is absent. Trust marks are not checked.
 */
class FederationTrustEvaluator internal constructor(
    private val fetcher: FederationFetcher,
    private val rules: ChainRules,
    private val offlineFallback: Boolean,
    private val nanoTime: () -> Long,
    decisionCacheTime: Duration = Duration.ZERO,
) : TrustEvaluator {
    /**
     * An evaluator that trusts what [anchor] vouches for, as the documents from [fetcher] say.
     *
     * @param maxChainLength the most statements a trust chain may hold: the leaf's
     *   configuration and the subordinate statements up to the anchor's. The anchor's own
     *   configuration, which may close a provided chain, is not counted. Four by default: a
     *   leaf under two intermediates.
     * @param offlineFallback false (the default) for a relying party that is online — every
     *   decision reflects the federation as it is now, unless `decisionCacheTime` says otherwise.
     *   True for deployments that must keep
     *   working through an outage: an entity that cannot be reached is then answered for by
     *   its document in the chain the credential carries. For a superior, the cost is not seeing
     *   its revocations until it is reachable again; for the issuer itself, whose own
     *   configuration is taken from the header too, a credential key it has rotated out may
     *   count again meanwhile, as the class documentation says. When an issuer is
     *   trusted this way the log has a warning naming the entities that did not answer. It is not
     *   repeated for ten minutes for the same entities, and stops at 20 different sets of them in
     *   that time.
     * @param maxStatementLifetime the longest a subordinate statement may be valid for, with a
     *   minute's tolerance on top.
     * @param maxEvaluationTime how long one evaluation may go on starting fetches and trying
     *   superiors: it ends at most one fetch later. With `offlineFallback` it must leave room for
     *   the time the documents that arrive take, and for one timeout of [fetcher]'s for each that
     *   does not: one for the issuer, each intermediate and the anchor, and for the other superiors
     *   they list, which are tried before the carried chain is. Two entities on one host count
     *   twice. With less, an outage makes the issuer untrusted. The default, thirty seconds, covers
     *   an issuer under one intermediate, with no other superior listed, when a fetch takes ten
     *   seconds at most, the default of [HttpFederationFetcher], and the documents that arrive take
     *   less than ten in all. Give more for longer chains, other superiors or a slower fetcher. It
     *   does not raise the number of fetches, which the class documentation gives.
     * @param decisionCacheTime how long a trusted decision may be given again for the same issuer
     *   without asking the federation; from zero, the default, to 15 minutes. It saves the fetches
     *   of a verification — three for an issuer directly under the anchor — so a sender who names a
     *   genuine issuer does not make the federation serve them each time, and a federation that is
     *   throttling or down still leaves recently seen issuers verified; the issuer and the anchor
     *   also stop seeing each verification. The cost is that a withdrawal, a changed key or a
     *   changed policy is heard later, by at most this time. It is off by default so that the
     *   decision reflects the federation as it is now. Only [TrustDecision.Trusted] decisions made
     *   from documents all fetched at that time are kept: never a failure, nor one that used a
     *   document from a `trust_chain` or came from `offlineFallback`. Never past the earliest `exp`
     *   of those documents, and for the last 256 issuers. For an issuer under an intermediate the
     *   kept decision is given only when the credential's `trust_chain` names the same superiors as
     *   the one it was made with, or neither has a `trust_chain`.
     */
    @Suppress("LongParameterList") // Settings, each independent of the others and with a default.
    constructor(
        anchor: TrustAnchorConfig,
        fetcher: FederationFetcher,
        clock: Clock,
        maxChainLength: Int = DEFAULT_MAX_CHAIN_LENGTH,
        offlineFallback: Boolean = false,
        maxStatementLifetime: Duration = DEFAULT_MAX_STATEMENT_LIFETIME,
        maxEvaluationTime: Duration = DEFAULT_MAX_EVALUATION_TIME,
        decisionCacheTime: Duration = Duration.ZERO,
    ) : this(
        fetcher,
        ChainRules(anchor, clock, maxChainLength, maxStatementLifetime, maxEvaluationTime),
        offlineFallback,
        System::nanoTime,
        decisionCacheTime,
    )

    private val leaves = LeafMemory()
    private val fallbackLog = FallbackLog(nanoTime)
    private val decisions = DecisionCache(decisionCacheTime, rules.clock)

    init {
        require(rules.maxStatementLifetime > Duration.ZERO) { "the maximum statement lifetime must be positive" }
        require(rules.maxEvaluationTime > Duration.ZERO) { "the maximum evaluation time must be positive" }
        require(decisionCacheTime >= Duration.ZERO && decisionCacheTime <= MAX_DECISION_CACHE_TIME) {
            "the decision cache time must be between zero and 15 minutes"
        }
        tellFetcher(anchorFetchEndpoint = null, memberUrls = emptyList(), validFor = Duration.ZERO)
    }

    override fun evaluate(issuerChain: IssuerTrustInput): TrustDecision =
        runCatching {
            // Before choosing a path: a credential without iss used to be refused online and
            // trusted offline, because the leaf of a provided chain was compared with the
            // issuer only when there was one. IT-Wallet 1.4.6 makes iss REQUIRED in the
            // credential, and the leaf must be the entity that issued it.
            val issuer = issuerChain.issuer ?: trustFail("credential has no iss claim")
            val provided = issuerChain.trustChain.ifEmpty { null }?.let { providedChainOf(it, issuer, rules) }
            evaluate(issuer, provided)
        }.getOrElse { failure ->
            when (failure) {
                is TrustFailure -> TrustDecision.Untrusted(failure.message)
                // Never the exception's own message: a parser's may quote the input it choked
                // on, and the input here is a credential header or a federation document.
                else -> TrustDecision.Untrusted("trust evaluation failed")
            }
        }

    private fun evaluate(
        issuer: String,
        provided: ProvidedChain?,
    ): TrustDecision.Trusted {
        val preferred = provided?.superiors.orEmpty()
        decisions.decisionFor(issuer, preferred)?.let { return it }
        val startedAt = decisions.now()
        val (chain, isResolved) = resolve(issuer, provided)
        learnFrom(chain)
        if (isResolved) decisions.keep(issuer, preferred, chain, startedAt)
        return chain.decision
    }

    /** The chain for [issuer], and whether it was resolved online rather than refreshed. */
    private fun resolve(
        issuer: String,
        provided: ProvidedChain?,
    ): Pair<ValidatedChain, Boolean> {
        val documents = FederationDocuments(fetcher, rules, nanoTime)
        return runCatching { resolveChain(documents, issuer, rules, provided?.superiors.orEmpty()) to true }
            .getOrElse { failure ->
                // Every other failure is the federation's answer, or this side's own.
                if (failure !is FederationUnreachable || !offlineFallback || provided == null) throw failure
                refreshAlongProvidedPath(documents, provided, rules, leaves.configurationOf(issuer)) to false
            }
    }

    /**
     * What a [chain] that has validated is good for beyond this decision. Until it has,
     * its documents and the hosts it names are whatever the sender of a credential chose.
     */
    private fun learnFrom(chain: ValidatedChain) {
        if (offlineFallback && chain.isLeafFetched) leaves.remember(chain.leaf)
        if (chain.unanswered.isNotEmpty()) fallbackLog.warn(chain.unanswered)
        tellFetcher(
            anchorFetchEndpoint = chain.links.last().fetchEndpoint,
            memberUrls = chain.memberUrls,
            validFor = Duration.between(rules.clock.instant(), chain.statements.minOf { it.expiresAt }),
        )
    }

    @OptIn(InternalZilathApi::class)
    private fun tellFetcher(
        anchorFetchEndpoint: String?,
        memberUrls: Collection<String>,
        validFor: Duration,
    ) {
        (fetcher as? FederationHostsListener)
            ?.onFederationHosts(rules.anchor.entityId, anchorFetchEndpoint, memberUrls, validFor)
    }
}

/** The longest a trusted decision may be kept: a bound on how late a withdrawal is heard. */
private val MAX_DECISION_CACHE_TIME: Duration = Duration.ofMinutes(MAX_DECISION_CACHE_MINUTES)

private const val MAX_DECISION_CACHE_MINUTES = 15L

/**
 * The trust anchor identity and federation keys, obtained out-of-band.
 *
 * Every key needs a `kid`, unique among them: the anchor's statements name the key that
 * signed them (OID-FED 1.0 §3), and only that key verifies them. The anchor's own entity
 * configuration publishes its keys with their `kid`s; copying that `jwks` is the way to
 * configure them.
 *
 * They stay as they are configured: what the anchor publishes later never changes them, and a
 * statement or a configuration of the anchor's signed with a key that is not here is refused.
 * So when the anchor announces a new key, add it beside the old one before the anchor starts to
 * sign with it, and take the old one out once nothing it signed is in use. Otherwise every
 * issuer is untrusted from that day on.
 */
data class TrustAnchorConfig(
    val entityId: String,
    val federationKeys: List<JWK>,
) {
    init {
        require(federationKeys.isNotEmpty()) { "the trust anchor needs at least one federation key" }
        val kids = federationKeys.map { it.keyID }
        require(kids.none { it.isNullOrEmpty() } && kids.toSet().size == kids.size) {
            "every trust anchor federation key needs a kid, unique among them"
        }
    }
}

/**
 * Thrown by a [FederationFetcher] when the server ANSWERS that the document does not exist
 * — HTTP 404 or 410 from a well-known URL or a fetch endpoint. That is how a superior
 * withdraws an entity: it stops serving the statement about it. The evaluator takes it as
 * the federation's answer, even with an offline fallback, which covers only a federation that
 * cannot be reached: that superior no longer vouches for the entity.
 */
class FederationDocumentNotFoundException(
    message: String? = null,
    cause: Throwable? = null,
) : RuntimeException(message, cause)

/**
 * Retrieves federation documents over HTTP; injectable so tests stay offline.
 *
 * SECURITY: every `url` it is given derives from content an attacker may influence — the `iss` of a
 * credential nobody has verified yet, `authority_hints` and `federation_fetch_endpoint`
 * values from documents that are only verified once the chain closes at the anchor. The
 * library enforces their shape — https with a hostname, no userinfo, no IP literals —
 * with one exception: the exact loopback names (localhost, 127.0.0.1, [::1]) are also
 * accepted as plain http or as literals, so local development needs no TLS. It never
 * resolves names, so the network boundary is this implementation's job: set aggressive
 * timeouts, cap the response size, refuse redirects or re-check each redirect target
 * against the same rules — and when the deployment has an internal network to protect,
 * refuse destinations that resolve into it. [HttpFederationFetcher] does, within the limit
 * [dev.zilath.verifier.core.HttpDocumentFetcher] states.
 *
 * One evaluation makes several fetches, one after the other on the thread that asked for it,
 * which may be the one serving a request: three for an issuer directly under the anchor, two more
 * for each entity between them, and up to 12 when documents lead elsewhere — anyone can write a
 * credential whose `iss` does. [FederationTrustEvaluator] starts none after its
 * `maxEvaluationTime`, so the longest it holds the thread is that and one timeout of the
 * fetcher's.
 */
fun interface FederationFetcher {
    /**
     * Returns the response body for [url]. Throws [FederationDocumentNotFoundException] when
     * the server says there is no such document, and any other exception on a transport
     * error, which counts as a host that cannot be reached.
     *
     * Except these, which say that the host was not asked, and for which a document the credential
     * carries is never used. They count as the cause of another exception too.
     * - [dev.zilath.verifier.core.LookupSlotsTakenException] and
     *   [dev.zilath.verifier.core.UnusableUrlException]: another superior is tried, if there is one.
     * - An [InterruptedException] or an [java.io.InterruptedIOException] that is not a timeout, or
     *   anything thrown while the thread is interrupted: the evaluation ends.
     */
    fun fetch(url: String): String
}

/**
 * What a [FederationFetcher] may implement as well, to be told which hosts a
 * [FederationTrustEvaluator] depends on and serve them apart from the names strangers choose.
 *
 * An interface of its own rather than a method of [FederationFetcher], which stays the one
 * function a lambda can be: a fetcher that knows nothing of this works as it always did.
 */
@InternalZilathApi
interface FederationHostsListener {
    /**
     * Called when the evaluator is built, with [anchorId] alone, and after a chain has validated,
     * never before: with the [anchorFetchEndpoint] its statement came from, when the anchor
     * answered, and the [memberUrls] of the entities below it, their ids and their fetch
     * endpoints. The chain is valid for [validFor] more.
     */
    fun onFederationHosts(
        anchorId: String,
        anchorFetchEndpoint: String?,
        memberUrls: Collection<String>,
        validFor: Duration,
    )
}
