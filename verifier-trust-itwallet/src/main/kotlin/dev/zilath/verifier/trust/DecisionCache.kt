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
import java.time.Clock
import java.time.Duration
import java.time.Instant

/**
 * The latest [TrustDecision.Trusted] made for each issuer from documents fetched at that
 * time, kept for [keepFor], never past the earliest `exp` of the documents it came from.
 * With a zero [keepFor] nothing is kept.
 *
 * Failures are never kept: one outage would go on refusing genuine holders.
 */
internal class DecisionCache(
    private val keepFor: Duration,
    private val clock: Clock,
) {
    private class Kept(
        val decision: TrustDecision.Trusted,
        val preferredSuperiors: List<String>,
        val isDirect: Boolean,
        val start: Start,
        val until: Instant,
    )

    /**
     * The start of an evaluation: what it fetches is at least as recent as [at]. The [order] tells
     * which of two started later, which their instants do not when they are the same or the clock
     * has been set back.
     */
    class Start(
        val at: Instant,
        val order: Long,
    )

    private val decisions = linkedMapOf<String, Kept>()
    private var started = 0L

    /** To be called before an evaluation fetches anything, and its result given to [keep]. */
    @Synchronized
    fun start(): Start = Start(clock.instant(), started++)

    /**
     * The decision kept for [issuer], if an evaluation now would walk the same way to it: an
     * issuer under the anchor itself is asked about there first, whatever the credential's chain
     * says. One further down is reached through the superiors that chain names, and another chain
     * of them may lead through other statements, to another decision.
     */
    @Synchronized
    fun decisionFor(
        issuer: String,
        preferredSuperiors: List<String>,
    ): TrustDecision.Trusted? {
        val kept = decisions[issuer] ?: return null
        val now = clock.instant()
        val isCurrent = !now.isBefore(kept.start.at) && now.isBefore(kept.until)
        val isSameWalk = kept.isDirect || kept.preferredSuperiors == preferredSuperiors
        return kept.decision.takeIf { isCurrent && isSameWalk }
    }

    /**
     * Keeps what [chain] decided for [issuer], in the evaluation that began with [start]. A chain
     * any document of which is not from this evaluation is not kept. Neither is one from an
     * evaluation that started before the one already kept.
     */
    @Synchronized
    fun keep(
        issuer: String,
        preferredSuperiors: List<String>,
        chain: ValidatedChain,
        start: Start,
    ) {
        if (keepFor.isZero || chain.unanswered.isNotEmpty()) return
        if (decisions[issuer].let { it != null && it.start.order > start.order }) return
        val documents = chain.statements + chain.links.mapNotNull { it.superiorConfiguration }
        val until = minOf(start.at.plus(keepFor), documents.minOf { it.expiresAt })
        decisions.remove(issuer)
        decisions[issuer] = Kept(chain.decision, preferredSuperiors, chain.links.size == 1, start, until)
        if (decisions.size > MAX_DECISIONS) decisions.remove(decisions.keys.first())
    }

    companion object {
        const val MAX_DECISIONS = 256
    }
}
