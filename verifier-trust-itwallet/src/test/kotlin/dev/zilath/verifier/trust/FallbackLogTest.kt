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

import dev.zilath.verifier.trust.FederationFixtures.ANCHOR_ID
import dev.zilath.verifier.trust.FederationFixtures.LEAF_ID
import dev.zilath.verifier.trust.FederationFixtures.inputFor
import dev.zilath.verifier.trust.FederationFixtures.offlineChain
import dev.zilath.verifier.trust.FederationFixtures.trustedKeyIds
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import java.util.logging.Handler
import java.util.logging.Level
import java.util.logging.LogRecord
import java.util.logging.Logger

/** An operator learns from the log that issuers are being trusted without the federation's answer. */
class FallbackLogTest {
    private val warnings = mutableListOf<String>()
    private val capture =
        object : Handler() {
            override fun publish(record: LogRecord) {
                if (record.level == Level.WARNING) warnings += record.message
            }

            override fun flush() = Unit

            override fun close() = Unit
        }

    /** Held, or the logging library may drop it together with the handler. */
    private val logger = Logger.getLogger(FederationTrustEvaluator::class.java.name)

    @BeforeEach
    fun listen() = logger.addHandler(capture)

    @AfterEach
    fun stop() = logger.removeHandler(capture)

    @Test
    fun `an issuer trusted without an answer is logged once, with the entities that gave none`() {
        val federation = ScriptedFederation.direct()
        val evaluator = evaluatorOver(federation, offlineFallback = true)
        val card = inputFor(trustChain = offlineChain())
        trustedKeyIds(evaluator.evaluate(card))
        assertThat(warnings).describedAs("everything answers").isEmpty()
        federation.goesSilent(ANCHOR_ID)
        repeat(3) { trustedKeyIds(evaluator.evaluate(card)) }
        assertThat(warnings).singleElement().asString().startsWith("no answer from $ANCHOR_ID: ")
        federation.goesSilent(LEAF_ID)
        trustedKeyIds(evaluator.evaluate(card))
        assertThat(warnings).hasSize(2)
        assertThat(warnings.last()).startsWith("no answer from $LEAF_ID $ANCHOR_ID: ")
    }

    @Test
    fun `a chain that does not validate is not logged`() {
        val evaluator = evaluatorOver(ScriptedFederation(), offlineFallback = true)
        val expired =
            FederationFixtures.signedStatement(
                FederationFixtures.anchorKey,
                ANCHOR_ID,
                LEAF_ID,
                expiresInSeconds = -120,
            )
        evaluator.evaluate(inputFor(trustChain = listOf(FederationFixtures.leafConfiguration(), expired)))
        assertThat(warnings).isEmpty()
    }

    @Test
    fun `the log is told again after a while, of so many issuers and no more, in bounded lines`() {
        var now = 0L
        val log = FallbackLog(nanoTime = { now })
        repeat(FallbackLog.MAX_LINES * 2) { log.warn(listOf("https://issuer$it.example")) }
        assertThat(warnings).hasSize(FallbackLog.MAX_LINES)
        now += FallbackLog.QUIET.toNanos()
        log.warn(listOf("https://issuer0.example/\r\nforged" + "A".repeat(10_000)))
        assertThat(warnings).hasSize(FallbackLog.MAX_LINES + 1)
        assertThat(warnings.last()).hasSizeLessThan(400).doesNotContain("\r", "\n")
    }
}
