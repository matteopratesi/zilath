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

import dev.zilath.verifier.core.InternalZilathApi
import dev.zilath.verifier.core.boundedPrintable
import java.time.Duration

/**
 * Tells the log when an issuer is trusted without an answer from the entities on its chain: a
 * withdrawal by one of them would not have been seen.
 *
 * Once every [QUIET] for the same entities, and for at most [MAX_LINES] different ones in that
 * time: an outage lasts for many presentations, and whoever has seen a chain can present it.
 */
internal class FallbackLog(
    private val nanoTime: () -> Long,
) {
    private val written = mutableMapOf<String, Long>()

    @OptIn(InternalZilathApi::class)
    fun warn(unanswered: List<String>) {
        val entities = boundedPrintable(unanswered.joinToString(" "))
        if (isDue(entities)) {
            logger.log(
                System.Logger.Level.WARNING,
                "no answer from $entities: an issuer is trusted on earlier documents, " +
                    "carried by its credential or remembered",
            )
        }
    }

    @Synchronized
    private fun isDue(entities: String): Boolean {
        val now = nanoTime()
        written.values.removeIf { now - it >= QUIET.toNanos() }
        val isDue = entities !in written && written.size < MAX_LINES
        if (isDue) written[entities] = now
        return isDue
    }

    companion object {
        val QUIET: Duration = Duration.ofMinutes(10)
        const val MAX_LINES = 20

        private val logger = System.getLogger(FederationTrustEvaluator::class.java.name)
    }
}
