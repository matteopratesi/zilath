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
import org.assertj.core.api.Assertions.assertThatThrownBy
import org.assertj.core.api.Assertions.catchThrowable
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Test
import java.io.IOException
import java.net.InetAddress
import java.net.URI
import java.net.UnknownHostException
import java.net.http.HttpTimeoutException
import java.time.Duration
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

/** Who shares a lookup with whom: names under `slow.example` do not resolve until the test ends. */
class NameLookupsTest {
    private val address = InetAddress.getByName("127.0.0.1")
    private val release = CountDownLatch(1)
    private val resolved = ConcurrentLinkedQueue<String>()

    private val lookups =
        NameLookups { host ->
            resolved += host
            if (host.endsWith("slow.example")) release.await()
            listOf(address)
        }

    @AfterEach
    fun answer() = release.countDown()

    private fun lookUp(
        host: String,
        within: Duration = PATIENCE,
    ) = lookups.addressesOf(host, FetchDeadline(within))

    /** Leaves a lookup of [host] waiting for the resolver, and gives up on it. */
    private fun leavePending(host: String) {
        do {
            assertThatThrownBy { lookUp(host, within = BRIEF) }.isInstanceOf(HttpTimeoutException::class.java)
        } while (host !in resolved)
    }

    private fun takeEveryOtherLookup() =
        repeat(HttpDocumentFetcher.MAX_CONCURRENT_LOOKUPS) { leavePending("stranger$it.slow.example") }

    @Test
    fun `the spellings of a host are one host`() {
        val spellings = listOf("https://ta.example/x", "https://TA.Example/x", "https://ta.example./x")
        assertThat(spellings.map { lookupNameOf(URI(it)) }).containsOnly("ta.example")
        assertThat(lookupNameOf(URI("http://[::1]:80/"))).isEqualTo("::1")
    }

    @Test
    fun `fetches of one host share its lookup, each within its own deadline`() {
        val patient = CompletableFuture.supplyAsync { lookUp("one.slow.example") }
        while ("one.slow.example" !in resolved) Thread.sleep(1)
        repeat(HttpDocumentFetcher.MAX_CONCURRENT_LOOKUPS * 2) { leavePending("one.slow.example") }
        assertThat(patient).isNotDone()
        // Another host still finds room: all of those took one lookup.
        assertThat(lookUp("other.example")).containsExactly(address)
        release.countDown()
        assertThat(patient.get(PATIENCE.toMillis(), TimeUnit.MILLISECONDS)).containsExactly(address)
        assertThat(resolved).containsExactly("one.slow.example", "other.example")
        // What a lookup answered is not kept: the next one asks again.
        lookUp("one.slow.example")
        assertThat(resolved).hasSize(3)
    }

    @Test
    fun `a lookup that fails is an IOException, and an error stays the error it is`() {
        val failures =
            mapOf(
                "unknown.example" to UnknownHostException("unknown.example"),
                "forbidden.example" to SecurityException("not allowed"),
                "memory.example" to OutOfMemoryError("Java heap space"),
            )
        val failing = NameLookups { host -> throw failures.getValue(host) }

        fun failureOf(host: String) = catchThrowable { failing.addressesOf(host, FetchDeadline(PATIENCE)) }
        assertThat(failureOf("unknown.example")).isSameAs(failures["unknown.example"])
        assertThat(failureOf("forbidden.example"))
            .isInstanceOf(IOException::class.java)
            .hasCause(failures["forbidden.example"])
        assertThat(failureOf("memory.example")).isSameAs(failures["memory.example"])
    }

    @Test
    fun `strangers take the lookups of strangers only`() {
        lookups.keepRoomForAnchor("ta.example", "fetch.ta.example")
        lookups.keepRoomForMembers(listOf("issuer.example"), validFor = Duration.ofHours(1))
        takeEveryOtherLookup()
        assertThatThrownBy { lookUp("never-seen.example") }
            .isInstanceOf(LookupSlotsTakenException::class.java)
            .hasMessage("refused: 16 name lookups already in progress")
        for (host in listOf("ta.example", "fetch.ta.example", "issuer.example")) {
            assertThat(lookUp(host)).describedAs(host).containsExactly(address)
        }
    }

    @Test
    fun `members cannot take the anchor's lookup`() {
        lookups.keepRoomForAnchor("ta.example", null)
        val members = List(NameLookups.MAX_MEMBER_HOSTS) { "member$it.slow.example" }
        lookups.keepRoomForMembers(members, validFor = Duration.ofHours(1))
        members.forEach(::leavePending)
        lookups.keepRoomForMembers(listOf("one-more.example"), validFor = Duration.ofHours(1))
        assertThatThrownBy { lookUp("one-more.example") }.isInstanceOf(LookupSlotsTakenException::class.java)
        assertThat(lookUp("ta.example")).containsExactly(address)
    }

    @Test
    fun `a member's host is kept until its chain expires, and only the latest ones are`() {
        lookups.keepRoomForMembers(listOf("expired.example"), validFor = Duration.ZERO)
        lookups.keepRoomForMembers(listOf("first.example", "again.example"), validFor = Duration.ofHours(1))
        // On a second chain, which expires sooner.
        lookups.keepRoomForMembers(listOf("again.example"), validFor = Duration.ZERO)
        val others = List(NameLookups.MAX_MEMBER_HOSTS - 1) { "member$it.example" }
        // Valid for longer than the nanosecond clock can say.
        lookups.keepRoomForMembers(others, validFor = Duration.ofSeconds(Long.MAX_VALUE))
        takeEveryOtherLookup()
        for (host in listOf("expired.example", "first.example")) {
            assertThatThrownBy { lookUp(host) }
                .describedAs(host)
                .isInstanceOf(LookupSlotsTakenException::class.java)
        }
        assertThat(lookUp("again.example")).containsExactly(address)
        assertThat(lookUp("member0.example")).containsExactly(address)
    }

    @Test
    fun `an anchor's fetch endpoint stays known when only its entity id is named again`() {
        lookups.keepRoomForAnchor("ta.example", "fetch.ta.example")
        lookups.keepRoomForAnchor("ta.example", null)
        takeEveryOtherLookup()
        assertThat(lookUp("fetch.ta.example")).containsExactly(address)
    }

    private companion object {
        val BRIEF: Duration = Duration.ofMillis(5)
        val PATIENCE: Duration = Duration.ofSeconds(10)
    }
}
