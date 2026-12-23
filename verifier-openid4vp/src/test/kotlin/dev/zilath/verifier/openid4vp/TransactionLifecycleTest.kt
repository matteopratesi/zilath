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

import dev.zilath.verifier.core.CredentialVerifier
import dev.zilath.verifier.core.DisclosedClaims
import dev.zilath.verifier.core.RawPresentation
import dev.zilath.verifier.core.RejectionReason
import dev.zilath.verifier.core.SdJwtVcCredentialVerifier
import dev.zilath.verifier.core.VerificationContext
import dev.zilath.verifier.core.VerificationResult
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import org.assertj.core.api.Assertions.assertThat
import org.assertj.core.api.Assertions.assertThatThrownBy
import org.junit.jupiter.api.Test

/** Two kinds of transaction in one store: with a response key and without, each its own flow's. */
class TransactionLifecycleTest : FlowTestSupport() {
    private val store = RetainingTransactionStore()
    private val pidFlow = OpenId4VpVerificationFlow(config, SdJwtVcCredentialVerifier(), store, clock)
    private val pid = PresentationRequest.forTestPid("urn:zilath:test:entitlement")
    private val proofOfAge = PresentationRequest.forAgeOver(18)
    private val age =
        TransactionLifecycle(
            store,
            clock,
            config.transactionTimeToLive,
            sameDeviceCallbackBase = null,
            System.getLogger("test"),
            TransactionKind(newResponseKey = null, digest = "ageFlow0") {
                it.expectedDocType() == PROOF_OF_AGE_DOC_TYPE
            },
        )

    private val presented = DirectPostBody(mapOf("vp_token" to "x"))
    private val declined = DirectPostBody(mapOf("error" to "access_denied"))
    private val ofAge = DisclosedClaims(buildJsonObject { put("age_over_18", JsonPrimitive(true)) })

    private fun ageAnswers(id: TransactionId) =
        age.handleWalletResponse(id, presented) { VerificationResult.Verified(ofAge) }

    @Test
    fun `a transaction without a response key is open, answered once, and expires`() {
        val opened = age.open(proofOfAge, FlowMode.CROSS_DEVICE)
        assertThat(store.get(opened.id)?.responseEncryptionKey).isNull()
        assertThat(age.whileOpen(opened.id) { transaction, _ -> transaction.id }).isEqualTo(opened.id)

        assertThat(ageAnswers(opened.id)).isEqualTo(HandledResponse(FlowOutcome.Verified(ofAge)))
        assertThat((ageAnswers(opened.id).outcome as FlowOutcome.Rejected).reason).isEqualTo(RejectionReason.REPLAY)
        assertThat(age.awaitOutcome(opened.id, opened.pollToken)).isEqualTo(FlowOutcome.Verified(ofAge))

        val late = age.open(proofOfAge, FlowMode.CROSS_DEVICE)
        clock.advance(config.transactionTimeToLive.plusSeconds(1))
        assertThat(age.whileOpen(late.id) { transaction, _ -> transaction.id }).isNull()
        assertThat(ageAnswers(late.id)).isEqualTo(HandledResponse(FlowOutcome.Expired))
        assertThat(age.awaitOutcome(opened.id, opened.pollToken)).isEqualTo(FlowOutcome.Expired)
    }

    @Test
    fun `an SD-JWT flow leaves the age transactions in its store alone, and knows none of them`() {
        // The static response key is configured: without the rule, the SD-JWT flow built a request
        // object for an age transaction, and any POST to its endpoint spent the nonce.
        val open = age.open(proofOfAge, FlowMode.CROSS_DEVICE)
        val answered = age.open(proofOfAge, FlowMode.CROSS_DEVICE)
        ageAnswers(answered.id)

        whetherExpiredOrNot(open.id, answered.id) {
            for (theirs in listOf(open, answered)) {
                assertThat(pidFlow.requestJwtFor(theirs.id)).isNull()
                assertThat(pidFlow.awaitOutcome(theirs.id, theirs.pollToken)).isEqualTo(FlowOutcome.Unknown)
                assertThat(pidFlow.consumeResponseCode(theirs.id, "any-code")).isNull()
                for (body in listOf(presented, declined)) {
                    assertThat(pidFlow.handleWalletResponse(theirs.id, body)).isEqualTo(unknown)
                }
            }
        }
    }

    @Test
    fun `an age flow leaves the SD-JWT transactions in its store alone, and knows none of them`() {
        val open = pidFlow.start(pid, FlowMode.SAME_DEVICE)
        val polled = pidFlow.start(pid)
        pidFlow.handleWalletResponse(polled.id, walletBody(polled, source = pidFlow))
        val returning = pidFlow.start(pid, FlowMode.SAME_DEVICE)
        val ticket = pidFlow.handleWalletResponse(returning.id, walletBody(returning, source = pidFlow)).redirectUri
        val code = checkNotNull(ticket).substringAfter("response_code=")

        whetherExpiredOrNot(open.id, polled.id, returning.id) {
            for (theirs in listOf(open, polled, returning)) {
                assertThat(age.whileOpen(theirs.id) { transaction, _ -> transaction.nonce }).isNull()
                assertThat(age.awaitOutcome(theirs.id, theirs.pollToken)).isEqualTo(FlowOutcome.Unknown)
                assertThat(age.consumeResponseCode(theirs.id, code)).isNull()
                assertThat(ageAnswers(theirs.id)).isEqualTo(unknown)
                assertThat(age.handleWalletResponse(theirs.id, declined) { error("not verified") }).isEqualTo(unknown)
            }
        }
    }

    @Test
    fun `the two public flows on one store each answer for their own`() {
        val ofAgeAlways =
            object : CredentialVerifier {
                override fun verify(
                    presentation: RawPresentation,
                    ctx: VerificationContext,
                ) = VerificationResult.Verified(ofAge)
            }
        val ageConfig = AgeVerificationConfiguration("https://rp.example/age", config.trustEvaluator)
        val ageFlow = AgeVerificationFlow(ageConfig, ofAgeAlways, store, clock)
        val byAge = ageFlow.start(proofOfAge)
        val byPid = pidFlow.start(pid)
        val ageBody = DirectPostBody(mapOf("vp_token" to """{"proof_of_age": ["x"]}""", "state" to byAge.id.value))
        val pidBody = walletBody(byPid, source = pidFlow)

        assertThat(pidFlow.handleWalletResponse(byAge.id, ageBody)).isEqualTo(unknown)
        assertThat(ageFlow.handleWalletResponse(byPid.id, pidBody)).isEqualTo(unknown)

        assertThat(ageFlow.handleWalletResponse(byAge.id, ageBody).outcome).isEqualTo(FlowOutcome.Verified(ofAge))
        assertThat(pidFlow.handleWalletResponse(byPid.id, pidBody).outcome)
            .isInstanceOf(FlowOutcome.Verified::class.java)
    }

    @Test
    fun `a flow leaves alone what another flow of its kind opened in the same store`() {
        // The other flow's trust evaluator and status checker would decide the answer.
        val elsewhere =
            listOf(
                config.copy(clientId = "https://other.example"),
                config.copy(endpoints = config.endpoints.copy(responseUriBase = "https://rp.example/other")),
            ).map { OpenId4VpVerificationFlow(it, SdJwtVcCredentialVerifier(), store, clock) }
        val open = pidFlow.start(pid)
        val returning = pidFlow.start(pid, FlowMode.SAME_DEVICE)
        val ticket = pidFlow.handleWalletResponse(returning.id, walletBody(returning, source = pidFlow)).redirectUri
        val code = checkNotNull(ticket).substringAfter("response_code=")

        whetherExpiredOrNot(open.id, returning.id) {
            for (other in elsewhere) {
                for (theirs in listOf(open, returning)) {
                    assertThat(other.requestJwtFor(theirs.id)).isNull()
                    assertThat(other.awaitOutcome(theirs.id, theirs.pollToken)).isEqualTo(FlowOutcome.Unknown)
                    assertThat(other.consumeResponseCode(theirs.id, code)).isNull()
                    for (body in listOf(presented, declined)) {
                        assertThat(other.handleWalletResponse(theirs.id, body)).isEqualTo(unknown)
                    }
                }
            }
        }
    }

    @Test
    fun `an age flow leaves alone what an age flow answered elsewhere opened`() {
        val verifier =
            object : CredentialVerifier {
                override fun verify(
                    presentation: RawPresentation,
                    ctx: VerificationContext,
                ) = VerificationResult.Verified(ofAge)
            }
        val (here, there) =
            listOf("https://rp.example/age", "https://rp.example/other-age").map {
                AgeVerificationFlow(AgeVerificationConfiguration(it, config.trustEvaluator), verifier, store, clock)
            }
        val started = here.start(proofOfAge)
        val body = DirectPostBody(mapOf("vp_token" to """{"proof_of_age": ["x"]}""", "state" to started.id.value))

        assertThat(there.handleWalletResponse(started.id, body)).isEqualTo(unknown)
        assertThat(here.handleWalletResponse(started.id, body).outcome).isEqualTo(FlowOutcome.Verified(ofAge))
    }

    @Test
    fun `a flow configured alike, as on another node, serves the transaction`() {
        val node = OpenId4VpVerificationFlow(config, SdJwtVcCredentialVerifier(), store, clock)
        val started = pidFlow.start(pid)
        assertThat(node.handleWalletResponse(started.id, walletBody(started, source = node)).outcome)
            .isInstanceOf(FlowOutcome.Verified::class.java)
    }

    @Test
    fun `an id of another shape than the generated one is served whatever it ends with`() {
        // Transactions opened before ids carried a digest have 22 characters.
        val generated = checkNotNull(store.get(pidFlow.start(pid).id))
        assertThat(generated.id.value).matches("[A-Za-z0-9_-]{30}")
        for (id in listOf("AAAAAAAAAAAAAAAAAAAAAA", "tx-1", "x".repeat(31), "." + "x".repeat(29))) {
            store.put(generated.copy(id = TransactionId(id)))
            assertThat(pidFlow.requestJwtFor(TransactionId(id))).`as`(id).isNotNull()
        }
    }

    @Test
    fun `the two values of a flow digest are joined unambiguously`() {
        assertThat(flowDigestOf("https://rp.example/a", "b")).isNotEqualTo(flowDigestOf("https://rp.example/", "ab"))
    }

    @Test
    fun `a transaction its flow could never complete is not opened`() {
        assertThatThrownBy { age.open(pid, FlowMode.CROSS_DEVICE) }.isInstanceOf(IllegalArgumentException::class.java)
        assertThatThrownBy { age.open(proofOfAge, FlowMode.SAME_DEVICE) }
            .isInstanceOf(IllegalArgumentException::class.java)
    }

    private val unknown = HandledResponse(FlowOutcome.Unknown)

    /** Runs [calls] before and after the time to live: neither time do they change what is stored. */
    private fun whetherExpiredOrNot(
        vararg ids: TransactionId,
        calls: () -> Unit,
    ) {
        val before = ids.map { checkNotNull(store.get(it)) }
        calls()
        assertThat(ids.map(store::get)).isEqualTo(before)
        clock.advance(config.transactionTimeToLive.plusSeconds(1))
        calls()
        assertThat(ids.map(store::get)).isEqualTo(before)
    }
}
