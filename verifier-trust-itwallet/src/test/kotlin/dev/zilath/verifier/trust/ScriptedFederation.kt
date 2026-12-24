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

import dev.zilath.verifier.core.HttpDocumentFetcher
import dev.zilath.verifier.trust.FederationFixtures.encode
import java.time.Duration

/**
 * A federation that answers as each test says, on a clock of its own: a fetch takes the time it is
 * given to take, and none passes in the meantime. A URL nothing was said about does not answer.
 */
internal class ScriptedFederation : FederationFetcher {
    /** Every URL asked for, in order. */
    val fetched = mutableListOf<String>()

    /** The clock an evaluator under test runs on, in nanoseconds. */
    var now = 0L
        private set

    private val answers = mutableMapOf<String, Answer>()

    private class Answer(
        val after: Duration,
        val outcome: () -> String,
    )

    override fun fetch(url: String): String {
        fetched += url
        val answer = answers[url] ?: Answer(SILENCE, ::silence)
        now += answer.after.toNanos()
        return answer.outcome()
    }

    /** From now on [url] answers with [outcome], [after] some time. */
    fun at(
        url: String,
        after: Duration = Duration.ZERO,
        outcome: () -> String,
    ) = apply { answers[url] = Answer(after, outcome) }

    fun publishes(
        entityId: String,
        configuration: String,
    ) = at(configurationUrl(entityId)) { configuration }

    fun vouches(
        superior: String,
        subject: String,
        statement: String,
    ) = at(statementUrl(superior, subject)) { statement }

    fun withdraws(
        superior: String,
        subject: String,
    ) = at(statementUrl(superior, subject)) { throw FederationDocumentNotFoundException() }

    /** Nothing at [entityId] answers any more. */
    fun goesSilent(entityId: String) = apply { answers.keys.removeIf { it.startsWith("$entityId/") } }

    companion object {
        /** How long a host that does not answer is waited for: as long as the library's fetcher does at most. */
        val SILENCE: Duration = HttpDocumentFetcher.DEFAULT_TOTAL_TIMEOUT

        fun configurationUrl(entityId: String) = "$entityId/.well-known/openid-federation"

        fun statementUrl(
            superior: String,
            subject: String,
        ) = "$superior/fetch?sub=${encode(subject)}"

        private fun silence(): Nothing = throw java.net.http.HttpTimeoutException("no answer")

        /** The leaf directly under the anchor, everything answering. */
        fun direct() =
            ScriptedFederation()
                .publishes(FederationFixtures.LEAF_ID, FederationFixtures.leafConfiguration())
                .publishes(FederationFixtures.ANCHOR_ID, FederationFixtures.anchorConfiguration())
                .vouches(
                    FederationFixtures.ANCHOR_ID,
                    FederationFixtures.LEAF_ID,
                    FederationFixtures.anchorStatementAboutLeaf(),
                )
    }
}

/** An evaluator over [federation] and on its clock. */
internal fun evaluatorOver(
    federation: ScriptedFederation,
    offlineFallback: Boolean = false,
    maxChainLength: Int = DEFAULT_MAX_CHAIN_LENGTH,
): FederationTrustEvaluator =
    FederationTrustEvaluator(
        federation,
        ChainRules(FederationFixtures.anchorConfig(), FederationFixtures.clock, maxChainLength),
        offlineFallback,
        nanoTime = { federation.now },
    )
