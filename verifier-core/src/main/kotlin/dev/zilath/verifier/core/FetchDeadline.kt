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

import java.io.IOException
import java.net.Socket
import java.net.http.HttpTimeoutException
import java.time.Duration
import java.util.concurrent.ScheduledThreadPoolExecutor
import java.util.concurrent.TimeUnit

/** The instant a fetch must be done by: [total] after it began. */
internal class FetchDeadline(
    private val total: Duration,
    private val nanoTime: () -> Long = System::nanoTime,
) {
    private val endsAt = nanoTime() + total.toNanos()

    /** What is left of the fetch's time; [HttpTimeoutException] once nothing is. */
    fun remaining(): Duration {
        val left = endsAt - nanoTime()
        if (left <= 0) throw exceeded()
        return Duration.ofNanos(left)
    }

    /** What a fetch ends with when its time is up, [cause] being how it noticed. */
    fun exceeded(cause: IOException? = null): HttpTimeoutException =
        HttpTimeoutException("the fetch did not complete within $total").apply { if (cause != null) initCause(cause) }

    /** [remaining] as a socket timeout: whole milliseconds, and never zero, which means none. */
    fun remainingMillis(): Int = remaining().toMillis().coerceIn(1L, Int.MAX_VALUE.toLong()).toInt()
}

/**
 * Closes the socket of a fetch when [deadline] is over, from outside the call the fetch is
 * blocked in: whatever that is — a connection, a handshake, a read, a write — it ends then with an
 * [IOException].
 *
 * It must be given the plain socket, never the `SSLSocket` over it. Closing that one writes to
 * the peer, and waits for a write already blocked: it would block the one thread every fetch's
 * deadline depends on.
 */
internal class SocketCutoff(
    deadline: FetchDeadline,
) {
    private var socket: Socket? = null
    private var over = false
    private val closing =
        SCHEDULER.schedule(::cut, deadline.remaining().toNanos(), TimeUnit.NANOSECONDS)

    /** Whether the time ran out, so that a failure of the fetch is the closed socket's. */
    val happened: Boolean
        @Synchronized get() = over

    /** From now on [plain] is the socket to close; at once, if the time is already over. */
    @Synchronized
    fun watch(plain: Socket) {
        socket = plain
        if (over) plain.close()
    }

    @Synchronized
    private fun cut() {
        over = true
        socket?.close()
    }

    fun cancel() {
        closing.cancel(false)
    }

    companion object {
        /** One thread for every fetcher: closing a plain socket does not block it. */
        val SCHEDULER =
            ScheduledThreadPoolExecutor(1) { task -> networkThread("zilath-fetch-deadline", task) }.apply {
                // Or every fetch that ended in time would stay queued until its deadline.
                removeOnCancelPolicy = true
                // Or the one thread, which counts as the pool's core, would never end.
                setKeepAliveTime(THREAD_IDLE_SECONDS, TimeUnit.SECONDS)
                allowCoreThreadTimeOut(true)
            }
    }
}
