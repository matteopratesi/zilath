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

import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test
import java.io.File
import java.time.Duration
import java.util.concurrent.TimeUnit
import kotlin.system.exitProcess

/** The periodic sweep outlives a task that fails while there is no memory left to allocate. */
class SweepUnderFullHeapTest {
    @Test
    fun `a sweep that fills the heap and throws is run again`() {
        // In a JVM of its own: filling the heap of this one would fail whatever runs beside it.
        val java = File(System.getProperty("java.home"), "bin/java").path
        val child =
            ProcessBuilder(
                java,
                "-Xmx32m",
                "-XX:+UseSerialGC",
                "-cp",
                System.getProperty("java.class.path"),
                FullHeapSweep::class.java.name,
            ).inheritIO().start()
        try {
            assertThat(child.waitFor(1, TimeUnit.MINUTES)).isTrue()
            assertThat(child.exitValue()).isZero()
        } finally {
            child.destroyForcibly()
        }
    }
}

/**
 * The child JVM: the first run of the task fills the heap and throws what that raised, and
 * the heap stays full for a while. Exits with 0 when the task runs again afterwards. Nothing
 * here may allocate while the heap is full.
 */
internal object FullHeapSweep : Runnable {
    private val hoard = arrayOfNulls<Any>(1_000_000)
    private var held = 0

    @Volatile
    private var runs = 0

    @Volatile
    private var filled = false

    override fun run() {
        runs++
        if (runs > 1) return
        val raised = fillHeap()
        filled = true
        throw raised
    }

    private fun fillHeap(): OutOfMemoryError {
        var size = 1 shl 20
        var last: OutOfMemoryError? = null
        while (held < hoard.size) {
            try {
                hoard[held] = if (size > 0) ByteArray(size) else Any()
                held++
            } catch (full: OutOfMemoryError) {
                last = full
                if (size == 0) break
                size /= 2
            }
        }
        return checkNotNull(last)
    }

    @JvmStatic
    fun main(args: Array<String>) {
        val handle = SharedDaemonSweepScheduler("zilath-full-heap-sweeper").schedule(Duration.ofMillis(PERIOD), this)
        while (!filled) Thread.sleep(PERIOD)
        Thread.sleep(FULL_FOR)
        // Element by element: a library call met for the first time would allocate to be linked.
        for (index in 0 until held) hoard[index] = null
        val before = runs
        var waited = 0
        while (runs == before && waited < PATIENCE) {
            Thread.sleep(PERIOD)
            waited++
        }
        // Not 1, which a JVM exits with when its main thread dies of an error.
        val status = if (runs > before) 0 else DROPPED
        handle.close()
        exitProcess(status)
    }

    private const val PERIOD = 50L
    private const val FULL_FOR = 500L
    private const val PATIENCE = 100
    private const val DROPPED = 3
}
