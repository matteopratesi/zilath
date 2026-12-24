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
import dev.zilath.verifier.core.RawPresentation
import dev.zilath.verifier.core.RejectionReason
import dev.zilath.verifier.core.VerificationContext
import dev.zilath.verifier.core.VerificationResult
import java.time.Clock

/**
 * Default [VerificationFlow] implementation.
 *
 * State machine per transaction: CREATED -> PRESENTED -> VERIFIED | REJECTED.
 * The nonce is consumed atomically on the first wallet response: any further
 * response is rejected as [RejectionReason.REPLAY] without touching the stored
 * outcome, and the checkout keeps polling the first result.
 *
 * It serves SD-JWT VC only: [start] refuses a request for an mdoc, whose device signature
 * covers a session transcript this flow does not build. [AgeVerificationFlow] serves the one
 * mdoc there is a flow for, the Proof of Age.
 *
 * [close] closes the store only when the flow created it ([withInMemoryStore]); a store
 * passed to the constructor is its owner's to close. A Spring bean of this class is closed
 * with its application context.
 */
class OpenId4VpVerificationFlow(
    private val config: RelyingPartyConfiguration,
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
            config.endpoints.sameDeviceCallbackBase,
            logger,
            TransactionKind(
                ::newTransactionEncryptionKey,
                flowDigestOf(config.clientId, config.endpoints.responseUriBase),
            ) { it.credentialFormat() != MSO_MDOC },
        )

    /** The store this flow created, and therefore closes. */
    private var ownedStore: AutoCloseable? = null

    override fun close() {
        ownedStore?.close()
    }

    override fun start(
        request: PresentationRequest,
        mode: FlowMode,
    ): StartedTransaction {
        require(request.credentialFormat() != MSO_MDOC) { "this flow does not verify mso_mdoc presentations" }
        require(mode == FlowMode.CROSS_DEVICE || config.endpoints.sameDeviceCallbackBase != null) {
            "same-device transactions need RpEndpoints.sameDeviceCallbackBase"
        }
        val opened = lifecycle.open(request, mode)
        val requestUri = "${config.endpoints.requestUriBase}/${opened.id.value}"
        return StartedTransaction(opened.id, requestUri, qrPayloadOf(config, requestUri), opened.pollToken)
    }

    override fun requestJwtFor(txId: TransactionId): String? = requestJwtFor(txId, null)

    override fun requestJwtFor(
        txId: TransactionId,
        walletNonce: String?,
    ): String? {
        require(walletNonce == null || walletNonce.length <= VerificationFlow.MAX_WALLET_NONCE_LENGTH) {
            "wallet_nonce exceeds ${VerificationFlow.MAX_WALLET_NONCE_LENGTH} characters"
        }
        return lifecycle.whileOpen(txId) { transaction, now -> buildRequestJwt(config, transaction, now, walletNonce) }
    }

    override fun handleWalletResponse(
        txId: TransactionId,
        body: DirectPostBody,
    ): HandledResponse = lifecycle.handleWalletResponse(txId, body) { transaction -> verifyResponse(transaction, body) }

    override fun awaitOutcome(
        txId: TransactionId,
        pollToken: PollToken,
    ): FlowOutcome = lifecycle.awaitOutcome(txId, pollToken)

    override fun consumeResponseCode(
        txId: TransactionId,
        code: String,
    ): PollToken? = lifecycle.consumeResponseCode(txId, code)

    private fun verifyResponse(
        transaction: Transaction,
        body: DirectPostBody,
    ): VerificationResult {
        checkWalletResponseSize(body, config.maxWalletResponseLength)
        val payload = config.profile.decodeWalletResponse(body, config, transaction.responseEncryptionKey)
        checkState(payload, transaction)
        checkWalletError(payload)
        checkEchoedNonce(payload, transaction)
        val compact =
            extractPresentation(payload, transaction.request.credentialQueryId, config.profile.acceptsBareVpToken)
        val context =
            VerificationContext(
                expectedNonce = transaction.nonce,
                expectedAudiences = acceptedAudiencesFor(config.clientId),
                expectedVcts = transaction.request.expectedVcts(),
                clock = clock,
                trustEvaluator = config.trustEvaluator,
                statusChecker = config.statusChecker,
                // What the query asked for, so that "verified" means the answer satisfies
                // the question and carries nothing more (OpenID4VP 1.0 §6.4.1). Before the
                // fourth internal review nothing on the response path read the query's
                // claims, and a presentation disclosing none of them came back Verified.
                requestedClaims = transaction.request.requestedClaims(),
            )
        return verifier.verify(RawPresentation.SdJwtVcPresentation(compact), context)
    }

    companion object {
        private val logger = System.getLogger(OpenId4VpVerificationFlow::class.java.name)

        /**
         * Convenience factory wiring the default in-memory store, which the flow owns and
         * closes with [close]. [maxTransactions] bounds what [VerificationFlow.start] may
         * allocate: see [InMemoryTransactionStore].
         */
        fun withInMemoryStore(
            config: RelyingPartyConfiguration,
            verifier: CredentialVerifier,
            clock: Clock = Clock.systemUTC(),
            maxTransactions: Int = InMemoryTransactionStore.DEFAULT_MAX_TRANSACTIONS,
        ): OpenId4VpVerificationFlow {
            val store = InMemoryTransactionStore(clock, maxTransactions)
            return OpenId4VpVerificationFlow(config, verifier, store, clock).also { it.ownedStore = store }
        }
    }
}
