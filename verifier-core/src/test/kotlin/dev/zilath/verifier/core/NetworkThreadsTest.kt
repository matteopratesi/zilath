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

import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test
import java.net.InetAddress
import java.time.Duration
import java.util.concurrent.CompletableFuture
import java.util.concurrent.TimeUnit

/**
 * The threads of the network code hold nothing of the application whose fetch started them, which a
 * container may undeploy while the library goes on serving others.
 */
class NetworkThreadsTest {
    /** What a thread sees of the one that started it. */
    private class Seen(
        val inherited: String?,
        val contextClassLoader: ClassLoader?,
        val isDaemon: Boolean,
    )

    private val ofTheApplication = InheritableThreadLocal<String>()

    private fun look() = Thread.currentThread().let { Seen(ofTheApplication.get(), it.contextClassLoader, it.isDaemon) }

    private fun assertDetached(seen: Seen) {
        assertThat(seen.inherited).isNull()
        assertThat(seen.contextClassLoader).isNull()
        assertThat(seen.isDaemon).isTrue()
    }

    @Test
    fun `a thread keeps nothing of the one that starts it`() {
        assertThat(Thread.currentThread().contextClassLoader).isNotNull()
        ofTheApplication.set("the application's")
        val byLookup = CompletableFuture<Seen>()
        val lookups =
            NameLookups {
                byLookup.complete(look())
                listOf(InetAddress.getLoopbackAddress())
            }
        lookups.addressesOf("issuer.example", FetchDeadline(PATIENCE))
        assertDetached(byLookup.get(PATIENCE.toSeconds(), TimeUnit.SECONDS))
        // The scheduler is one for the whole process, and its thread may have been there before.
        val byDeadline = CompletableFuture<Seen>()
        SocketCutoff.SCHEDULER.threadFactory
            .newThread { byDeadline.complete(look()) }
            .start()
        assertDetached(byDeadline.get(PATIENCE.toSeconds(), TimeUnit.SECONDS))
    }

    @Test
    fun `the thread that watches the deadlines ends when there is none to watch`() {
        val scheduler = SocketCutoff.SCHEDULER
        assertThat(scheduler.allowsCoreThreadTimeOut()).isTrue()
        assertThat(scheduler.getKeepAliveTime(TimeUnit.SECONDS)).isEqualTo(30)
    }

    private companion object {
        val PATIENCE: Duration = Duration.ofSeconds(10)
    }
}
