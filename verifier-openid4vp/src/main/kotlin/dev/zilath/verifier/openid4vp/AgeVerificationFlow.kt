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
import dev.zilath.verifier.core.MdocRequestBinding
import dev.zilath.verifier.core.RawPresentation
import dev.zilath.verifier.core.RejectionReason
import dev.zilath.verifier.core.VerificationContext
import dev.zilath.verifier.core.VerificationResult
import java.net.URLEncoder
import java.nio.charset.StandardCharsets
import java.time.Clock

/**
 * Asks a wallet for a Proof of Age under the EU Age Verification Profile (Annex A of its
 * technical specification), which is OpenID4VP 1.0 cut down: the whole request travels in the
 * link, unsigned, and the response comes back by `direct_post`, not encrypted beyond TLS.
 *
 * [start] takes a request for the doctype `eu.europa.ec.av.1` only, which
 * [PresentationRequest.forAgeOver] builds: a relying party nobody has authenticated has no
 * business asking for an identity document. [verifier] is the `MdocCredentialVerifier` of
 * `verifier-mdoc`, or another that verifies a [RawPresentation.MdocPresentation].
 *
 * **[FlowOutcome.Verified] does not mean old enough.** It means that the document is genuine and
 * answers this request; `age_over_18` may be there and be `false`. The claims are
 * `{"eu.europa.ec.av.1": {"age_over_18": true}}`: read the value, and let pass only a `true`.
 *
 * The application serves the endpoint, `POST` [AgeVerificationConfiguration.responseUriBase]`/{id}`
 * with a form body, passes it to [handleWalletResponse], and answers the wallet in JSON:
 * - [FlowOutcome.Verified]: 200 and `{}`, whatever the age. Whether the person may go on is told
 *   to the checkout, not to the wallet;
 * - [FlowOutcome.WalletErrorAcknowledged]: 200 and `{}`;
 * - anything else: 400, with a sentence for the user that is always the same, never
 *   [FlowOutcome.Rejected.detail].
 *
 * There is no return leg, so [start] refuses [FlowMode.SAME_DEVICE]. On the phone that has the
 * wallet, offer the same link to tap and poll [awaitOutcome] as for a QR code. Whoever receives
 * the link can answer it, with a Proof of Age of their own: nothing in the profile ties the
 * answer to the browser that asked.
 *
 * A transaction lives as in [OpenId4VpVerificationFlow]: one response accepted, the outcome read
 * with the poll token, nothing readable past the time to live. The two flows may share a store.
 * [close] closes the store only when the flow created it ([withInMemoryStore]).
 */
class AgeVerificationFlow(
    private val config: AgeVerificationConfiguration,
    private val verifier: CredentialVerifier,
    store: TransactionStore,
    private val clock: Clock,
) : VerificationFlow,
    AutoCloseable {
    private val lifecycle =
        TransactionLifecycle(
            store,
            clock,
            config.transactionTimeToLive,
            sameDeviceCallbackBase = null,
            logger,
            TransactionKind(
                newResponseKey = null,
                // Its client id is the response URI behind a fixed prefix (see clientIdOf).
                digest = flowDigestOf(REDIRECT_URI_PREFIX + config.responseUriBase, config.responseUriBase),
            ) { it.expectedDocType() == PROOF_OF_AGE_DOC_TYPE },
        )

    /** The store this flow created, and therefore closes. */
    private var ownedStore: AutoCloseable? = null

    override fun close() {
        ownedStore?.close()
    }

    /**
     * Opens a transaction and returns the link that carries the whole request, for the QR code or
     * for the user to tap: [StartedTransaction.qrPayload], and [StartedTransaction.requestUri]
     * with the same value, since there is no request object to fetch.
     */
    override fun start(
        request: PresentationRequest,
        mode: FlowMode,
    ): StartedTransaction {
        require(request.expectedDocType() == PROOF_OF_AGE_DOC_TYPE) {
            "the Age Verification Profile asks for a $PROOF_OF_AGE_DOC_TYPE document and no other"
        }
        require(mode == FlowMode.CROSS_DEVICE) { "the Age Verification Profile has no same-device return" }
        val opened = lifecycle.open(request, mode)
        val link = linkOf(opened, request)
        return StartedTransaction(opened.id, link, link, opened.pollToken)
    }

    /** Always null: the profile has no request object, the link carries the request. */
    override fun requestJwtFor(txId: TransactionId): String? = null

    override fun handleWalletResponse(
        txId: TransactionId,
        body: DirectPostBody,
    ): HandledResponse = lifecycle.handleWalletResponse(txId, body) { transaction -> verifyResponse(transaction, body) }

    override fun awaitOutcome(
        txId: TransactionId,
        pollToken: PollToken,
    ): FlowOutcome = lifecycle.awaitOutcome(txId, pollToken)

    /** Always null: without a same-device return no response code is ever issued. */
    override fun consumeResponseCode(
        txId: TransactionId,
        code: String,
    ): PollToken? = lifecycle.consumeResponseCode(txId, code)

    /** The request by value, with the parameters in the order of the example in Annex A. */
    private fun linkOf(
        opened: TransactionLifecycle.Opened,
        request: PresentationRequest,
    ): String {
        val responseUri = responseUriOf(opened.id)
        val parameters =
            listOf(
                "response_type" to "vp_token",
                "response_mode" to "direct_post",
                "client_id" to clientIdOf(responseUri),
                "response_uri" to responseUri,
                "dcql_query" to request.dcqlQuery.toString(),
                "nonce" to opened.nonce,
                "state" to opened.id.value,
            )
        return config.authorizationEndpoint + "?" +
            parameters.joinToString("&") { (name, value) ->
                // The encoder writes a form, where a space is a plus: not every reader of a link knows.
                "$name=" + URLEncoder.encode(value, StandardCharsets.UTF_8).replace("+", "%20")
            }
    }

    private fun responseUriOf(id: TransactionId): String = "${config.responseUriBase}/${id.value}"

    private fun clientIdOf(responseUri: String): String = REDIRECT_URI_PREFIX + responseUri

    private fun verifyResponse(
        transaction: Transaction,
        body: DirectPostBody,
    ): VerificationResult {
        checkWalletResponseSize(body, config.maxWalletResponseLength)
        if (body.response != null) flowReject(RejectionReason.MALFORMED, "the response must not be encrypted")
        val payload = plainResponseOf(body)
        checkState(payload, transaction)
        val deviceResponse =
            extractPresentation(payload, transaction.request.credentialQueryId, acceptsBareVpToken = false)
        val responseUri = responseUriOf(transaction.id)
        val clientId = clientIdOf(responseUri)
        val context =
            VerificationContext(
                expectedNonce = transaction.nonce,
                expectedAudiences = setOf(clientId),
                clock = clock,
                trustEvaluator = config.trustEvaluator,
                statusChecker = config.statusChecker,
                requestedClaims = transaction.request.requestedClaims(),
                mdocBinding = MdocRequestBinding(PROOF_OF_AGE_DOC_TYPE, clientId, responseUri),
            )
        return verifier.verify(RawPresentation.MdocPresentation(deviceResponse), context)
    }

    companion object {
        private val logger = System.getLogger(AgeVerificationFlow::class.java.name)

        /** The client identifier prefix of a relying party known only by where it is answered (§5.9.3). */
        private const val REDIRECT_URI_PREFIX = "redirect_uri:"

        /**
         * Convenience factory wiring the default in-memory store, which the flow owns and closes
         * with [close]. [maxTransactions] bounds what [VerificationFlow.start] may allocate: see
         * [InMemoryTransactionStore].
         */
        fun withInMemoryStore(
            config: AgeVerificationConfiguration,
            verifier: CredentialVerifier,
            clock: Clock = Clock.systemUTC(),
            maxTransactions: Int = InMemoryTransactionStore.DEFAULT_MAX_TRANSACTIONS,
        ): AgeVerificationFlow {
            val store = InMemoryTransactionStore(clock, maxTransactions)
            return AgeVerificationFlow(config, verifier, store, clock).also { it.ownedStore = store }
        }
    }
}
