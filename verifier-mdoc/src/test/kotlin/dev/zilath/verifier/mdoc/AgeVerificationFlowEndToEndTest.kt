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
package dev.zilath.verifier.mdoc

import dev.zilath.verifier.core.MdocRequestBinding
import dev.zilath.verifier.core.RejectionReason
import dev.zilath.verifier.mdoc.MdocFixtures.DOC_TYPE
import dev.zilath.verifier.mdoc.MdocFixtures.resource
import dev.zilath.verifier.openid4vp.AgeVerificationConfiguration
import dev.zilath.verifier.openid4vp.AgeVerificationFlow
import dev.zilath.verifier.openid4vp.DirectPostBody
import dev.zilath.verifier.openid4vp.FlowOutcome
import dev.zilath.verifier.openid4vp.InMemoryTransactionStore
import dev.zilath.verifier.openid4vp.PollToken
import dev.zilath.verifier.openid4vp.PresentationRequest
import dev.zilath.verifier.openid4vp.Transaction
import dev.zilath.verifier.openid4vp.TransactionId
import dev.zilath.verifier.openid4vp.TransactionState
import dev.zilath.verifier.openid4vp.TransactionStore
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Test
import org.multipaz.cbor.DataItem
import org.multipaz.cbor.Simple
import org.multipaz.cbor.Tstr
import org.multipaz.cbor.Uint
import java.net.URLDecoder
import java.nio.charset.StandardCharsets
import java.time.Clock
import java.time.Instant
import java.time.ZoneOffset

/**
 * [AgeVerificationFlow] with the real verifier behind it, which neither module's own tests have:
 * once with the bytes AltID sent, once with a wallet that knows nothing but the link.
 */
class AgeVerificationFlowEndToEndTest {
    private val clock = Clock.fixed(Instant.parse("2026-12-18T12:00:00Z"), ZoneOffset.UTC)
    private val store = InMemoryTransactionStore(clock)
    private val request = PresentationRequest.forAgeOver(18)

    @AfterEach
    fun closeStore() = store.close()

    private fun flow(
        responseUriBase: String,
        anchors: List<X509TrustAnchor>,
        transactions: TransactionStore = store,
    ) = AgeVerificationFlow(
        AgeVerificationConfiguration(responseUriBase, X509TrustEvaluator(anchors, clock)),
        MdocCredentialVerifier(),
        transactions,
        clock,
    )

    /**
     * The transaction is put in the store as the flow would have written it, with the id and the
     * nonce AltID answered. `state` is the one thing not as received: the server that captured the
     * response had a value of its own there, and this flow has the transaction id. No signature
     * covers it. That id is the capture server's, of a shape no flow generates, and the signed
     * response URI ends with it: the response is posted under an id of the generated shape, and
     * the store finds the transaction under it.
     */
    @Test
    fun `what AltID sent is accepted by the flow, once`() {
        val received =
            resource("dev/zilath/verifier/mdoc/altid-stabletest-2026-12-18/response.txt")
                .lines()
                .filter { '=' in it }
                .associate { it.substringBefore('=') to it.substringAfter('=') }
        val responseUri = received.getValue("responseUri")
        val id = TransactionId(responseUri.substringAfterLast('/'))
        store.put(
            Transaction(
                id = id,
                nonce = received.getValue("nonce"),
                state = TransactionState.CREATED,
                createdAt = clock.instant(),
                expiresAt = clock.instant().plusSeconds(300),
                request = request,
                pollTokenHash = "not read here",
            ),
        )
        val issuer = X509TrustAnchor.fromPem(resource("trust/altid-test-issuer.pem"), setOf(DOC_TYPE))
        val posted = TransactionId("A".repeat(30))
        val flow = flow(responseUri.substringBeforeLast('/'), issuer, aliasing(posted, id))
        val body = DirectPostBody(mapOf("vp_token" to received.getValue("vp_token"), "state" to id.value))

        assertAge(flow.handleWalletResponse(posted, body).outcome, ofAge = true)
        assertThat((flow.handleWalletResponse(posted, body).outcome as FlowOutcome.Rejected).reason)
            .isEqualTo(RejectionReason.REPLAY)
    }

    @Test
    fun `a wallet that reads the link and signs what it says is accepted, whatever the age`() {
        val wallet = TestWallet()
        val flow = flow("https://shop.example/age", trusting(wallet))
        for (ofAge in listOf(true, false)) {
            val started = flow.start(request)
            val age = if (ofAge) Simple.TRUE else Simple.FALSE
            val outcome = flow.handleWalletResponse(started.id, answer(wallet, parametersOf(started.qrPayload), age))
            assertAge(outcome.outcome, ofAge)
            assertAge(flow.awaitOutcome(started.id, started.pollToken), ofAge)
            assertThat(isOver18(flow.awaitOutcome(started.id, started.pollToken))).isEqualTo(ofAge)
            assertThat(isOver18(flow.awaitOutcome(started.id, PollToken("another")))).isFalse()
        }
    }

    @Test
    fun `a value the issuer did not sign as a boolean is verified, and is not old enough`() {
        val wallet = TestWallet()
        val flow = flow("https://shop.example/age", trusting(wallet))
        for (value in listOf(Tstr("true"), Uint(1UL))) {
            val started = flow.start(request)
            val outcome = flow.handleWalletResponse(started.id, answer(wallet, parametersOf(started.qrPayload), value))
            assertThat(outcome.outcome).isInstanceOf(FlowOutcome.Verified::class.java)
            assertThat(isOver18(flow.awaitOutcome(started.id, started.pollToken))).isFalse()
        }
    }

    @Test
    fun `a presentation made for one link does not answer another`() {
        val wallet = TestWallet()
        val flow = flow("https://shop.example/age", trusting(wallet))
        val first = flow.start(request)
        val second = flow.start(request)

        val forTheFirst = answer(wallet, parametersOf(first.qrPayload), Simple.TRUE)
        val moved = DirectPostBody(forTheFirst.parameters + ("state" to second.id.value))
        assertThat((flow.handleWalletResponse(second.id, moved).outcome as FlowOutcome.Rejected).reason)
            .isEqualTo(RejectionReason.INVALID_KEY_BINDING)
    }

    /** The store, answering for [kept] when it is asked for [alias]. */
    private fun aliasing(
        alias: TransactionId,
        kept: TransactionId,
    ) = object : TransactionStore by store {
        private fun resolve(id: TransactionId) = if (id == alias) kept else id

        override fun get(id: TransactionId) = store.get(resolve(id))

        override fun compareAndUpdate(
            id: TransactionId,
            update: (Transaction) -> Transaction,
        ) = store.compareAndUpdate(resolve(id), update)
    }

    /** As the README has it. */
    private fun isOver18(outcome: FlowOutcome): Boolean =
        outcome is FlowOutcome.Verified &&
            (outcome.claims.claims["eu.europa.ec.av.1"] as? JsonObject)?.get("age_over_18") == JsonPrimitive(true)

    private fun trusting(wallet: TestWallet) =
        listOf(X509TrustAnchor(MdocFixtures.javaCertificate(wallet.issuerCertificate), setOf(DOC_TYPE)))

    private fun parametersOf(link: String): Map<String, String> =
        link.substringAfter('?').split('&').associate {
            it.substringBefore('=') to URLDecoder.decode(it.substringAfter('='), StandardCharsets.UTF_8)
        }

    private fun answer(
        wallet: TestWallet,
        asked: Map<String, String>,
        ageOver18: DataItem,
    ): DirectPostBody {
        val binding = MdocRequestBinding(DOC_TYPE, asked.getValue("client_id"), asked.getValue("response_uri"))
        val response =
            wallet.deviceResponse(
                binding,
                asked.getValue("nonce"),
                items = issuerItems(mapOf(DOC_TYPE to mapOf("age_over_18" to ageOver18))),
            )
        val vpToken = """{"proof_of_age":["${response.base64Url()}"]}"""
        return DirectPostBody(mapOf("vp_token" to vpToken, "state" to asked.getValue("state")))
    }

    private fun assertAge(
        outcome: FlowOutcome?,
        ofAge: Boolean,
    ) {
        assertThat(outcome).isInstanceOf(FlowOutcome.Verified::class.java)
        assertThat((outcome as FlowOutcome.Verified).claims.claims)
            .isEqualTo(Json.parseToJsonElement("""{"$DOC_TYPE":{"age_over_18":$ofAge}}"""))
    }
}
