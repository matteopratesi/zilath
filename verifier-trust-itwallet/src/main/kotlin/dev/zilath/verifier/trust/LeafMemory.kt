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

import java.time.Instant

/**
 * The entity configuration fetched from each issuer's own host, for when that host does
 * not answer: see [standInFor]. Only configurations from a chain that validated belong here —
 * anyone can name a host of theirs as an issuer, and it would serve whatever fills this.
 *
 * Of several for one issuer the one with the latest `iat` is kept, not the one that came last:
 * evaluations may end in another order than they began, and one machine behind a host may still
 * serve what the others no longer do. The older one may list a credential key since rotated out.
 *
 * At most [MAX_CONFIGURATIONS], and [MAX_CHARACTERS] of them in all, which for a JWT is as many
 * bytes; the ones remembered longest ago make room.
 */
internal class LeafMemory {
    private class Served(
        val issuedAt: Instant,
        val serialized: String,
    )

    private val configurations = linkedMapOf<String, Served>()

    @Synchronized
    fun remember(leaf: EntityStatement) {
        val known = configurations.remove(leaf.subject)
        configurations[leaf.subject] =
            known?.takeIf { it.issuedAt > leaf.issuedAt } ?: Served(leaf.issuedAt, leaf.serialized)
        while (configurations.size > MAX_CONFIGURATIONS || size() > MAX_CHARACTERS) {
            configurations.remove(configurations.keys.first())
        }
    }

    @Synchronized
    fun configurationOf(entityId: String): EntityStatement? =
        configurations[entityId]?.let { parseStatement(it.serialized) }

    private fun size(): Int = configurations.values.sumOf { it.serialized.length }

    companion object {
        const val MAX_CONFIGURATIONS = 64

        /** Room for that many of the production issuer's size, 40 KB, and to spare. */
        const val MAX_CHARACTERS = 4 shl 20
    }
}
