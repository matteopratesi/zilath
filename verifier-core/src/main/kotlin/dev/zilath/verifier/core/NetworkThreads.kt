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

/** How long a thread of the network code waits for more work before it ends. */
internal const val THREAD_IDLE_SECONDS = 30L

/**
 * A daemon thread for the network code, whose threads outlive the fetch that starts them and may
 * serve the fetches of others.
 *
 * It takes neither the inheritable thread-locals nor the context class loader of the thread that
 * starts it: in a container both belong to the application that happened to fetch first, and
 * would keep it in memory after it was undeployed. For the same reason the pools let their
 * threads end after [THREAD_IDLE_SECONDS] without work.
 */
internal fun networkThread(
    name: String,
    task: Runnable,
): Thread =
    Thread(null, task, name, 0, false).apply {
        isDaemon = true
        contextClassLoader = null
    }
