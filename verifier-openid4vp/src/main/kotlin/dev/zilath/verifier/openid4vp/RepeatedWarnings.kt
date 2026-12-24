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
package dev.zilath.verifier.openid4vp

import java.util.concurrent.ConcurrentHashMap

/**
 * Warnings about the federation documents of a relying party, which are read again for every
 * wallet: each is logged when it is new for its entity id, and again when it changes or comes
 * back after [forget], not every time. [consequence] ends each of them.
 */
internal class RepeatedWarnings(
    private val logger: System.Logger,
    private val consequence: String,
) {
    /** The message last logged for each entity id. */
    private val last = ConcurrentHashMap<String, String>()

    /** Logs [message], unless it was the last one about [entityId]. */
    fun warn(
        entityId: String,
        message: String,
    ) {
        if (last.size >= MAX_ENTITIES && !last.containsKey(entityId)) last.clear()
        if (last.put(entityId, message) != message) {
            logger.log(System.Logger.Level.WARNING, "$message: $consequence")
        }
    }

    /** What was wrong with [entityId] no longer is: the same fault is logged again if it returns. */
    fun forget(entityId: String) {
        last.remove(entityId)
    }

    private companion object {
        /** One entry per relying party is expected; a process with more starts the memory again. */
        const val MAX_ENTITIES = 1000
    }
}
