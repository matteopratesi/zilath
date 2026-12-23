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

import dev.zilath.verifier.core.CredentialStatus
import dev.zilath.verifier.core.CredentialVerifier
import dev.zilath.verifier.core.DisclosedClaims
import dev.zilath.verifier.core.MdocRequestBinding
import dev.zilath.verifier.core.RawPresentation
import dev.zilath.verifier.core.RejectionReason
import dev.zilath.verifier.core.StatusIssuerTrust
import dev.zilath.verifier.core.StatusReference
import dev.zilath.verifier.core.TestVectors
import dev.zilath.verifier.core.VerificationContext
import dev.zilath.verifier.core.VerificationResult
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import org.assertj.core.api.Assertions.assertThat
import org.assertj.core.api.Assertions.assertThatThrownBy
import org.junit.jupiter.api.Test
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.ValueSource
import java.net.URLEncoder
import java.nio.charset.StandardCharsets
import java.time.Duration

/**
 * The flow of the Age Verification Profile up to the verifier, which is a fake here: what the
 * link says, what a response has to look like, and what the verifier is asked to check. The
 * verification of the document is `verifier-mdoc`'s.
 */
class AgeVerificationFlowTest {
    /** Answers what it is told to, and keeps what it was asked. */
    private class FakeVerifier : CredentialVerifier {
        var ofAge = true
        val asked = mutableListOf<Pair<RawPresentation, VerificationContext>>()

        override fun verify(
            presentation: RawPresentation,
            ctx: VerificationContext,
        ): VerificationResult {
            asked += presentation to ctx
            return VerificationResult.Verified(claims(ofAge))
        }
    }

    private val clock = SteppingClock(TestVectors.NOW)
    private val verifier = FakeVerifier()
    private val store = RetainingTransactionStore()
    private val config =
        AgeVerificationConfiguration(
            responseUriBase = "https://shop.example/age/response",
            trustEvaluator = TestVectors.trustIssuerEc(),
        )
    private val flow = AgeVerificationFlow(config, verifier, store, clock)
    private val request = PresentationRequest.forAgeOver(18)

    private fun answerTo(
        started: StartedTransaction,
        vpToken: String = """{"proof_of_age": ["$DEVICE_RESPONSE"]}""",
    ) = DirectPostBody(mapOf("vp_token" to vpToken, "state" to started.id.value))

    @Test
    fun `the link carries the whole request, as in the example of Annex A`() {
        val started = flow.start(request)
        val id = started.id.value
        val nonce = checkNotNull(store.get(started.id)).nonce

        val responseUri = "https%3A%2F%2Fshop.example%2Fage%2Fresponse%2F$id"
        assertThat(started.qrPayload).isEqualTo(
            "av://?response_type=vp_token&response_mode=direct_post&client_id=redirect_uri%3A$responseUri" +
                "&response_uri=$responseUri&dcql_query=$ANNEX_A_QUERY&nonce=$nonce&state=$id",
        )
        assertThat(started.requestUri).isEqualTo(started.qrPayload)
        assertThat(started.toString()).doesNotContain(started.pollToken.value)
    }

    @Test
    fun `each transaction has its own nonce, and no response key`() {
        val stored = List(2) { checkNotNull(store.get(flow.start(request).id)) }
        assertThat(stored.map { it.nonce }.toSet()).hasSize(2)
        assertThat(stored.map { it.nonce.length }).containsOnly(43)
        assertThat(stored.map { it.responseEncryptionKey }).containsOnlyNulls()
    }

    @Test
    fun `there is no request object to fetch and no response code to redeem`() {
        val started = flow.start(request)
        assertThat(flow.requestJwtFor(started.id)).isNull()
        assertThat(flow.requestJwtFor(started.id, "wallet-nonce")).isNull()
        flow.handleWalletResponse(started.id, answerTo(started))
        assertThat(flow.consumeResponseCode(started.id, "any-code")).isNull()
    }

    @Test
    fun `the link can start with an app link instead of the scheme`() {
        val appLink = config.copy(authorizationEndpoint = "https://wallet.example/oid4vp")
        val started = AgeVerificationFlow(appLink, verifier, store, clock).start(request)
        assertThat(started.qrPayload).startsWith("https://wallet.example/oid4vp?response_type=vp_token&")
    }

    @Test
    fun `the verifier is asked about this request and nothing else`() {
        val started = flow.start(request)
        val handled = flow.handleWalletResponse(started.id, answerTo(started))

        val (presentation, context) = verifier.asked.single()
        assertThat(presentation).isEqualTo(RawPresentation.MdocPresentation(DEVICE_RESPONSE))
        val responseUri = "https://shop.example/age/response/${started.id.value}"
        assertThat(context.mdocBinding)
            .isEqualTo(MdocRequestBinding("eu.europa.ec.av.1", "redirect_uri:$responseUri", responseUri))
        assertThat(started.qrPayload).contains("&nonce=${context.expectedNonce}&")
        assertThat(context.expectedAudiences).containsExactly("redirect_uri:$responseUri")
        assertThat(context.requestedClaims).isEqualTo(request.requestedClaims())
        assertThat(context.trustEvaluator).isSameAs(config.trustEvaluator)
        assertThat(context.statusChecker).isSameAs(config.statusChecker)
        assertThat(context.clock).isSameAs(clock)

        assertThat(handled).isEqualTo(HandledResponse(FlowOutcome.Verified(claims(ofAge = true))))
        assertThat(flow.awaitOutcome(started.id, started.pollToken)).isEqualTo(handled.outcome)
    }

    @Test
    fun `a person who is not old enough is verified too, and the value says so`() {
        verifier.ofAge = false
        val started = flow.start(request)
        assertThat(flow.handleWalletResponse(started.id, answerTo(started)).outcome)
            .isEqualTo(FlowOutcome.Verified(claims(ofAge = false)))
    }

    @Test
    fun `only a Proof of Age is asked for, and only without a return leg`() {
        val identity = PresentationRequest.forDocType("eu.europa.ec.eudi.pid.1", listOf(PID_BIRTH_DATE), "pid")
        val sdJwt = PresentationRequest.forTestPid("urn:zilath:test:entitlement")
        for (other in listOf(identity, sdJwt)) {
            assertThatThrownBy { flow.start(other) }
                .isInstanceOf(IllegalArgumentException::class.java)
                .hasMessageContaining("asks for a eu.europa.ec.av.1 document")
        }
        assertThatThrownBy { flow.start(request, FlowMode.SAME_DEVICE) }
            .isInstanceOf(IllegalArgumentException::class.java)
            .hasMessageContaining("no same-device return")
    }

    @ParameterizedTest
    @ValueSource(
        strings = [
            // Not the object keyed by query that OpenID4VP 1.0 has: the presentation alone, a list of them.
            DEVICE_RESPONSE,
            "[\"$DEVICE_RESPONSE\"]",
            "\"$DEVICE_RESPONSE\"",
            "{}",
            "{\"proof_of_age\": []}",
            "{\"proof_of_age\": [true]}",
            "{\"pid\": [\"$DEVICE_RESPONSE\"]}",
            // What was not asked for is not ignored: it would go unverified.
            "{\"proof_of_age\": [\"$DEVICE_RESPONSE\", \"$DEVICE_RESPONSE\"]}",
            "{\"proof_of_age\": [\"$DEVICE_RESPONSE\"], \"pid\": [\"$DEVICE_RESPONSE\"]}",
        ],
    )
    fun `a vp_token of another shape is malformed, and the verifier never sees it`(vpToken: String) {
        val started = flow.start(request)
        assertMalformed(started, answerTo(started, vpToken).parameters)
    }

    @Test
    fun `an encrypted response, a wrong state or one too large is malformed`() {
        val fine = { started: StartedTransaction -> answerTo(started).parameters }
        val bodies =
            listOf<(StartedTransaction) -> Map<String, String>>(
                { mapOf("response" to "a.b.c.d.e", "state" to it.id.value) },
                { fine(it) + ("response" to "a.b.c.d.e") },
                { mapOf("state" to it.id.value) },
                { fine(it) - "state" },
                { fine(it) + ("state" to "another") },
                { fine(it) + ("padding" to "x".repeat(config.maxWalletResponseLength)) },
            )
        for (body in bodies) {
            val started = flow.start(request)
            assertMalformed(started, body(started))
        }
    }

    private fun assertMalformed(
        started: StartedTransaction,
        parameters: Map<String, String>,
    ) {
        val outcome = flow.handleWalletResponse(started.id, DirectPostBody(parameters)).outcome
        assertThat((outcome as FlowOutcome.Rejected).reason).isEqualTo(RejectionReason.MALFORMED)
        assertThat(verifier.asked).isEmpty()
        assertThat(flow.awaitOutcome(started.id, started.pollToken)).isEqualTo(outcome)
    }

    @Test
    fun `a transaction is answered once, by a presentation or by an error`() {
        val replay = FlowOutcome.Rejected(RejectionReason.REPLAY, "transaction nonce already consumed")
        val declined = DirectPostBody(mapOf("error" to "access_denied"))

        val presented = flow.start(request)
        flow.handleWalletResponse(presented.id, answerTo(presented))
        assertThat(flow.handleWalletResponse(presented.id, answerTo(presented))).isEqualTo(HandledResponse(replay))
        assertThat(verifier.asked).hasSize(1)

        val refused = flow.start(request)
        val acknowledged = HandledResponse(FlowOutcome.WalletErrorAcknowledged("access_denied"))
        assertThat(flow.handleWalletResponse(refused.id, declined)).isEqualTo(acknowledged)
        assertThat(flow.handleWalletResponse(refused.id, answerTo(refused))).isEqualTo(HandledResponse(replay))
        assertThat(flow.awaitOutcome(refused.id, refused.pollToken)).isEqualTo(acknowledged.outcome)
        assertThat(verifier.asked).hasSize(1)
    }

    @Test
    fun `the outcome is read with the poll token alone, and until the time to live`() {
        val started = flow.start(request)
        assertThat(flow.awaitOutcome(started.id, started.pollToken)).isEqualTo(FlowOutcome.Pending)
        flow.handleWalletResponse(started.id, answerTo(started))
        assertThat(flow.awaitOutcome(started.id, PollToken("another"))).isEqualTo(FlowOutcome.Unknown)

        val unanswered = flow.start(request)
        clock.advance(config.transactionTimeToLive.plusSeconds(1))
        assertThat(flow.awaitOutcome(started.id, started.pollToken)).isEqualTo(FlowOutcome.Expired)
        assertThat(store.get(started.id)?.outcome).isEqualTo(FlowOutcome.Expired)
        assertThat(flow.handleWalletResponse(unanswered.id, answerTo(unanswered)).outcome)
            .isEqualTo(FlowOutcome.Expired)
        assertThat(verifier.asked).hasSize(1)
    }

    @Test
    fun `closing the flow closes the store it created, and only that one`() {
        val owning = AgeVerificationFlow.withInMemoryStore(config, verifier, clock)
        owning.start(request)
        owning.close()
        assertThatThrownBy { owning.start(request) }.isInstanceOf(IllegalStateException::class.java)

        val shared = InMemoryTransactionStore(clock)
        AgeVerificationFlow(config, verifier, shared, clock).close()
        AgeVerificationFlow(config, verifier, shared, clock).start(request)
        shared.close()
    }

    @ParameterizedTest
    @ValueSource(
        strings = [
            "http://shop.example/response",
            "shop.example/response",
            "https:///response",
            "https://shop.example/response/",
            "https://shop.example/response?shop=1",
            "https://shop.example/response#top",
            "https://shop.example/a response",
            "",
            // What a URL library may write back in another way, over which the device would then sign.
            "HTTPS://shop.example/response",
            "https://Shop.example/response",
            "https://shop.example/età",
            "https://shop.example/a/../response",
            "https://shop.example/../response",
            "https://shop.example/..",
            "https://shop.example/response/.",
            "https://shop.example//response",
            "https://shop.example:443/response",
            "https://shop.example:/response",
            "https://shop.example:99999/response",
            "https://user:secret@shop.example/response",
        ],
    )
    fun `a response URI in no canonical form is refused at construction`(responseUriBase: String) {
        assertThatThrownBy { config.copy(responseUriBase = responseUriBase) }
            .isInstanceOf(IllegalArgumentException::class.java)
            .hasMessageContaining("canonical form")
    }

    @ParameterizedTest
    @ValueSource(
        strings = [
            "https://shop.example",
            "https://shop.example/age-check/v1.0/response_uri",
            "https://shop.example:8443/response",
            "https://xn--caff-8oa.example/et%C3%A0",
            "https://127.0.0.1/response",
            "https://[::1]:8443/response",
        ],
    )
    fun `a response URI in canonical form is taken as it is`(responseUriBase: String) {
        val started =
            AgeVerificationFlow(
                config.copy(responseUriBase = responseUriBase),
                verifier,
                store,
                clock,
            ).start(request)
        val encoded = URLEncoder.encode(responseUriBase, StandardCharsets.UTF_8)
        assertThat(started.qrPayload).contains("&response_uri=$encoded%2F${started.id.value}&")
    }

    @Test
    fun `a space in the link is percent-encoded, not a plus`() {
        val query =
            PresentationRequest.forDocType(
                "eu.europa.ec.av.1",
                listOf("eu.europa.ec.av.1" to "age_over_18"),
                "proof of age",
            )
        assertThat(flow.start(query).qrPayload).contains("proof%20of%20age").doesNotContain("+")
    }

    @Test
    fun `the other settings are checked at construction too`() {
        val wrong =
            listOf<() -> AgeVerificationConfiguration>(
                { config.copy(authorizationEndpoint = "av") },
                { config.copy(authorizationEndpoint = "av://?x=1") },
                { config.copy(authorizationEndpoint = "https://wallet.example/#x") },
                { config.copy(authorizationEndpoint = "http://wallet.example/oid4vp") },
                { config.copy(authorizationEndpoint = "HTTP://wallet.example/oid4vp") },
                { config.copy(maxWalletResponseLength = 0) },
                { config.copy(transactionTimeToLive = Duration.ZERO) },
                { config.copy(transactionTimeToLive = RelyingPartyConfiguration.MAX_TIME_TO_LIVE.plusSeconds(1)) },
            )
        for (settings in wrong) {
            assertThatThrownBy { settings() }.isInstanceOf(IllegalArgumentException::class.java)
        }
    }

    @Test
    fun `a verifier that asks for a status is told it is not known, unless the application says better`() {
        val answer =
            config.statusChecker.check(
                StatusReference("https://issuer.example/status", 1),
                StatusIssuerTrust(null, emptyList()),
            )
        assertThat(answer).isEqualTo(CredentialStatus.UNKNOWN)
    }

    private companion object {
        const val DEVICE_RESPONSE = "o2d2ZXJzaW9u"
        val PID_BIRTH_DATE = "eu.europa.ec.eudi.pid.1" to "birth_date"

        /** `dcql_query` as the example in Annex A of the Age Verification Profile has it. */
        const val ANNEX_A_QUERY =
            "%7B%22credentials%22%3A%5B%7B%22id%22%3A%22proof_of_age%22%2C%22format%22%3A%22mso_mdoc%22%2C" +
                "%22meta%22%3A%7B%22doctype_value%22%3A%22eu.europa.ec.av.1%22%7D%2C%22claims%22%3A%5B%7B" +
                "%22path%22%3A%5B%22eu.europa.ec.av.1%22%2C%22age_over_18%22%5D%7D%5D%7D%5D%7D"

        fun claims(ofAge: Boolean) =
            DisclosedClaims(
                Json.parseToJsonElement("""{"eu.europa.ec.av.1": {"age_over_18": $ofAge}}""").jsonObject,
            )
    }
}
