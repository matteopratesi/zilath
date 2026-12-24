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

import dev.zilath.verifier.core.LookupSlotsTakenException
import dev.zilath.verifier.core.UnusableUrlException
import java.io.InterruptedIOException
import java.net.SocketTimeoutException
import java.net.URLEncoder
import java.net.http.HttpTimeoutException
import java.nio.charset.StandardCharsets
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException

/**
 * The federation's documents as one evaluation sees them, fetched through the integrator's
 * [FederationFetcher] and not yet validated.
 *
 * What a URL answered, a document or a failure, is remembered here until the evaluation ends, so
 * no URL is fetched twice and a host that is down is waited for once. No fetch starts once
 * [ChainRules.maxEvaluationTime] is over, by [nanoTime], or after [MAX_FETCHES] of them — or
 * those of one walk of the longest chain the rules allow, when that takes more. Either limit
 * ends the evaluation: see [EvaluationOver]. What is remembered here is free to ask for again,
 * so a walk that may do so without end asks for the time itself: see [requireTimeLeft].
 */
internal class FederationDocuments(
    private val fetcher: FederationFetcher,
    private val rules: ChainRules,
    private val nanoTime: () -> Long,
) {
    private val startedAt = nanoTime()
    private val outcomes = mutableMapOf<String, Result<EntityStatement>>()

    /** A walk fetches the leaf's configuration, then two documents for each statement above it. */
    private val maxFetches = maxOf(MAX_FETCHES, 2L * rules.maxChainLength - 1)

    /**
     * The entity configuration of [entityId] from its well-known URL, once the id has the shape
     * an entity id must have; its `iss` and `sub` must be [entityId]. Its signature and validity
     * are not checked here: the leaf's are with the rest of the chain, the anchor's before it is
     * used (see [anchorConfiguration]), an intermediate's before a chain through it is accepted.
     * That of a superior from which no chain comes together is never checked.
     */
    fun configurationOf(entityId: String): EntityStatement {
        requireUsableEntityId(entityId)
        val statement = document(entityId.trimEnd('/') + WELL_KNOWN_FEDERATION, "an entity configuration")
        if (statement.issuer != entityId || statement.subject != entityId) {
            trustFail("a fetched entity configuration has mismatched iss/sub")
        }
        return statement
    }

    /**
     * The anchor's entity configuration, verified with the configured keys. Every chain ends at
     * the anchor, so without this one no other superior is worth asking, and its failure says so.
     */
    fun anchorConfiguration(): EntityStatement =
        runCatching { configurationOf(rules.anchor.entityId).also { requireGenuineAnchorConfiguration(it, rules) } }
            .getOrElse { failure ->
                throw when (failure) {
                    is FederationUnreachable -> AnchorUnreachable(failure.message.orEmpty())
                    is TrustFailure -> EvaluationOver(failure.message.orEmpty())
                    else -> failure
                }
            }

    /**
     * The statement about [subject] served at [endpoint], a superior's fetch endpoint, once
     * that has the shape one must have. Its signature is verified with the rest of the chain.
     */
    fun statementAbout(
        subject: String,
        endpoint: String,
    ): EntityStatement {
        requireUsableFetchEndpoint(endpoint)
        val separator = if ('?' in endpoint) '&' else '?'
        val url = "$endpoint${separator}sub=${URLEncoder.encode(subject, StandardCharsets.UTF_8)}"
        return document(url, "a subordinate statement")
    }

    /** [what] is one of this file's fixed phrases: it ends up in the reason of the decision. */
    private fun document(
        url: String,
        what: String,
    ): EntityStatement = outcomes.getOrPut(url) { runCatching { parseStatement(fetch(url, what)) } }.getOrThrow()

    private fun fetch(
        url: String,
        what: String,
    ): String {
        requireRoomForAnother()
        return runCatching { fetcher.fetch(url) }.getOrElse { throw failureFor(it, what) }
    }

    private fun requireRoomForAnother() {
        if (outcomes.size >= maxFetches) {
            throw EvaluationOver("the trust evaluation needs more than $maxFetches documents")
        }
        requireTimeLeft()
    }

    /** Ends the evaluation once its time is over. */
    fun requireTimeLeft() {
        if (nanoTime() - startedAt >= TimeUnit.NANOSECONDS.convert(rules.maxEvaluationTime)) {
            throw EvaluationOver("the trust evaluation did not complete within ${rules.maxEvaluationTime}")
        }
    }
}

/**
 * What a fetcher's [failure] to bring back [what] means for the chain.
 *
 * [FederationDocumentNotFoundException] is the federation's answer — for a subordinate
 * statement, the way a superior withdraws, that is revokes, an entity. An interrupt
 * ends the evaluation, and a refusal of the fetcher's own is [NotAsked]: the federation was not
 * asked, for a reason that is on this side. Any other exception means that no answer came back:
 * [FederationUnreachable]. An error, out of memory for one, is none of these and stays as it is.
 */
private fun failureFor(
    failure: Throwable,
    what: String,
): Throwable =
    when {
        failure !is Exception -> failure
        failure is FederationDocumentNotFoundException -> TrustFailure("the federation does not publish $what")
        wasInterrupted(failure) -> EvaluationOver("the evaluation was interrupted while fetching $what")
        causesOf(failure).any { it is LookupSlotsTakenException || it is UnusableUrlException } ->
            NotAsked("the fetcher refused to ask for $what")
        else -> FederationUnreachable("cannot fetch $what")
    }

/**
 * Whether [failure] is the thread's interrupt, not the host's silence: an application that gives
 * up on a verification interrupts it, and every fetch fails from then on. The thread stays
 * interrupted, for the caller to see.
 */
private fun wasInterrupted(failure: Exception): Boolean {
    // Throwing it cleared the flag, and a fetcher that wrapped it may not have set it again.
    if (causesOf(failure).any { it is InterruptedException }) Thread.currentThread().interrupt()
    return Thread.currentThread().isInterrupted || causesOf(failure).any { it is InterruptedIOException }
}

/** [failure] and its causes, which a fetcher that wraps another may add to, down to a timeout if there is one. */
private fun causesOf(failure: Exception): Sequence<Throwable> =
    generateSequence<Throwable>(failure) { it.cause }.take(MAX_CAUSES).takeWhile { !isTimeout(it) }

/**
 * Whether [failure] is a timeout, which is a host that does not answer. Several are
 * [InterruptedIOException]s: the JDK's [SocketTimeoutException], and those of clients an
 * integrator's fetcher may use, which say so only in their name (`ConnectTimeoutException`,
 * Apache HttpClient 4) or in their message ("timeout", OkHttp).
 */
private fun isTimeout(failure: Throwable): Boolean =
    when (failure) {
        is HttpTimeoutException, is SocketTimeoutException, is TimeoutException -> true
        is InterruptedIOException -> "Timeout" in failure.javaClass.simpleName || failure.message == "timeout"
        else -> false
    }

/** Enough for the longest chain of the default length, with a few superiors that lead nowhere. */
private const val MAX_FETCHES = 12L

/** More than any wrapper adds, and an end to causes that go round in a circle. */
private const val MAX_CAUSES = 8
