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
import java.io.InterruptedIOException
import java.net.InetAddress
import java.net.URI
import java.net.http.HttpTimeoutException
import java.time.Duration
import java.util.Locale
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ExecutionException
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.SynchronousQueue
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException

/**
 * The name [target]'s host is looked up by, and the one form in which two hosts are compared:
 * lower case, without the dot that may end it or the brackets of an IPv6 literal. DNS gives all
 * those spellings one answer; taken for different hosts, they would each take a lookup.
 */
internal fun lookupNameOf(target: URI): String =
    target.host
        .removeSurrounding("[", "]")
        .lowercase(Locale.ROOT)
        .removeSuffix(".")

/**
 * The name lookups of one fetcher, by [resolve], each on a thread it keeps until the resolver
 * returns. Hosts are named as [lookupNameOf] writes them.
 *
 * There is at most one lookup in flight per host, shared by the fetches that need it: a host that
 * does not resolve takes one thread, however often it is asked for. The threads are in three
 * parts, and a lookup that finds no room in its own is refused:
 *
 * - an anchor's hosts are never refused: they come from the deployment's configuration, and one
 *   lookup at a time for each is what bounds them;
 * - the hosts of members, from chains that validated up to an anchor, have [MAX_MEMBER_HOSTS],
 *   as many as the hosts that are remembered;
 * - every other host, named by a credential or a document nobody has verified, shares
 *   [HttpDocumentFetcher.MAX_CONCURRENT_LOOKUPS].
 */
internal class NameLookups(
    private val resolve: (String) -> List<InetAddress>,
) {
    private val inFlight = mutableMapOf<String, CompletableFuture<List<InetAddress>>>()

    /** The host of each anchor, and that of its fetch endpoint: the same until another is known. */
    private val anchorHosts = mutableMapOf<String, String>()

    /** The members' hosts, the one named longest ago first, and when each expires, on the nanosecond clock. */
    private val memberHosts = linkedMapOf<String, Long>()

    private val anchorLookups = lookupThreads(Int.MAX_VALUE)
    private val memberLookups = lookupThreads(MAX_MEMBER_HOSTS)
    private val otherLookups = lookupThreads(HttpDocumentFetcher.MAX_CONCURRENT_LOOKUPS)

    /**
     * The addresses [host] resolves to; waits no longer than [deadline]. Any failure is an
     * [IOException], except an [Error] of the lookup's, which is thrown as it is.
     */
    fun addressesOf(
        host: String,
        deadline: FetchDeadline,
    ): List<InetAddress> {
        val timeout = deadline.remaining()
        val lookup = lookupOf(host)
        // A fetch that gives up leaves the lookup to the others that may be waiting for it.
        throw try {
            return lookup.get(timeout.toNanos(), TimeUnit.NANOSECONDS)
        } catch (late: TimeoutException) {
            HttpTimeoutException("the name lookup did not complete within $timeout").apply { initCause(late) }
        } catch (failed: ExecutionException) {
            when (val cause = failed.cause) {
                // An error, out of memory for one, says nothing about the host: as an IOException it
                // would read as a host that cannot be reached.
                is IOException, is Error -> cause
                else -> IOException("the name lookup failed", cause)
            }
        } catch (interrupted: InterruptedException) {
            Thread.currentThread().interrupt()
            InterruptedIOException("interrupted while waiting for the name lookup").apply { initCause(interrupted) }
        }
    }

    @Synchronized
    fun keepRoomForAnchor(
        host: String,
        fetchEndpointHost: String?,
    ) {
        if (fetchEndpointHost != null) anchorHosts[host] = fetchEndpointHost else anchorHosts.putIfAbsent(host, host)
    }

    @Synchronized
    fun keepRoomForMembers(
        hosts: Collection<String>,
        validFor: Duration,
    ) {
        // Saturates, where Duration.toNanos would throw for a chain valid for centuries.
        val expiry = System.nanoTime() + TimeUnit.NANOSECONDS.convert(validFor)
        hosts.forEach { host ->
            // A superior is on many chains: the one that lasts longest counts.
            val known = memberHosts.remove(host)
            memberHosts[host] = if (known != null && known - expiry > 0) known else expiry
        }
        while (memberHosts.size > MAX_MEMBER_HOSTS) memberHosts.remove(memberHosts.keys.first())
    }

    @Synchronized
    private fun lookupOf(host: String): CompletableFuture<List<InetAddress>> =
        inFlight[host] ?: CompletableFuture<List<InetAddress>>().also { lookup ->
            val threads = threadsFor(host)
            try {
                threads.execute {
                    val outcome = runCatching { resolve(host) }
                    landed(host)
                    outcome.fold(lookup::complete, lookup::completeExceptionally)
                }
            } catch (busy: RejectedExecutionException) {
                throw LookupSlotsTakenException(
                    "refused: ${threads.maximumPoolSize} name lookups already in progress",
                    busy,
                )
            }
            inFlight[host] = lookup
        }

    @Synchronized
    private fun landed(host: String) {
        inFlight.remove(host)
    }

    private fun threadsFor(host: String): ThreadPoolExecutor {
        val now = System.nanoTime()
        // The difference, not the values: the nanosecond clock may wrap around.
        memberHosts.values.removeIf { expiry -> expiry - now <= 0 }
        return when {
            host in anchorHosts.keys || host in anchorHosts.values -> anchorLookups
            host in memberHosts -> memberLookups
            else -> otherLookups
        }
    }

    companion object {
        /** How many hosts of validated chains have room of their own at once. */
        const val MAX_MEMBER_HOSTS = 64
    }
}

/** Up to [most] daemon threads, started as they are needed; past that a task is rejected, never queued. */
private fun lookupThreads(most: Int) =
    ThreadPoolExecutor(0, most, THREAD_IDLE_SECONDS, TimeUnit.SECONDS, SynchronousQueue()) { task ->
        networkThread("zilath-name-lookup", task)
    }
