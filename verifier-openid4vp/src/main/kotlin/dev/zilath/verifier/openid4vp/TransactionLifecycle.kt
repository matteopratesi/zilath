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

import com.nimbusds.jose.jwk.ECKey
import dev.zilath.verifier.core.RejectionReason
import dev.zilath.verifier.core.VerificationResult
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.util.concurrent.locks.LockSupport

/** What tells the transactions of one flow from those another flow keeps in the same store. */
internal class TransactionKind(
    /**
     * Makes the response encryption key each transaction holds until a response consumes it, or
     * null for a flow whose responses are not encrypted.
     */
    val newResponseKey: (() -> ECKey)?,
    /** The [flowDigestOf] of the flow, which ends the id of every transaction it opens. */
    val digest: String,
    /** Whether a request is one the flow serves. No request may be served by two flows. */
    val serves: (PresentationRequest) -> Boolean,
)

/**
 * What ends the id of a transaction, after its random part: the first 8 base64url characters
 * of a SHA-256 of the flow's [clientId] and [responseUriBase], joined with the length of the
 * first so that no two pairs read alike. By it a flow tells its own transactions from those
 * another flow of the same kind keeps in the same store, on every node configured with the same
 * two values. It is computed from public values and anyone can compute it: it is not a secret
 * and authenticates nothing. Two flows with the same client id and response URI base get the
 * same one and are not told apart.
 */
internal fun flowDigestOf(
    clientId: String,
    responseUriBase: String,
): String = secretHashOf("${clientId.length}:$clientId$responseUriBase").take(FLOW_DIGEST_LENGTH)

private const val FLOW_DIGEST_LENGTH = 8

private const val TRANSACTION_ID_BYTES = 16

/** The length of a generated id: [TRANSACTION_ID_BYTES] in base64url without padding, and the digest. */
private const val GENERATED_ID_LENGTH = (TRANSACTION_ID_BYTES * 4 + 2) / 3 + FLOW_DIGEST_LENGTH

private fun isBase64UrlChar(char: Char): Boolean =
    char in 'A'..'Z' || char in 'a'..'z' || char in '0'..'9' || char == '-' || char == '_'

/**
 * Whether [id] has a shape [TransactionLifecycle.open] generates or, without the digest, used
 * to generate. An id comes from the URL of a request nobody has authenticated: one of any
 * other shape is unknown, and no store is asked for it.
 */
private fun isMintedShape(id: TransactionId): Boolean {
    val length = id.value.length
    val minted = length == GENERATED_ID_LENGTH || length == GENERATED_ID_LENGTH - FLOW_DIGEST_LENGTH
    return minted && id.value.all(::isBase64UrlChar)
}

/** A transaction no response has spent yet. One with an outcome has been answered. */
private fun isOpen(transaction: Transaction): Boolean =
    transaction.state == TransactionState.CREATED && transaction.outcome == null

private const val RECORD_ATTEMPTS = 3

private const val RECORD_RETRY_PAUSE_NANOS = 2_000_000L

/**
 * [call], made again when it throws, [RECORD_ATTEMPTS] times in all; what the last attempt
 * throws is passed on. For the one write that must not be lost to a transient fault of the
 * store. The pause is one an interrupt does not turn into a second failure.
 */
private fun <T> retried(call: () -> T): T {
    repeat(RECORD_ATTEMPTS - 1) {
        try {
            return call()
        } catch (ignored: Exception) {
            LockSupport.parkNanos(RECORD_RETRY_PAUSE_NANOS)
        }
    }
    return call()
}

/** What the flow records for [failure], thrown while a response was judged. */
private fun outcomeOfFailure(
    failure: Throwable,
    logger: System.Logger,
): FlowOutcome =
    when (failure) {
        is FlowRejection -> FlowOutcome.Rejected(failure.reason, failure.detail)
        is WalletErrorInResponse -> failure.outcome
        is MalformedWalletResponseException ->
            FlowOutcome.Rejected(RejectionReason.MALFORMED, "the wallet response could not be decoded")
        else -> {
            // Application-supplied TrustEvaluator/StatusChecker beans may throw anything:
            // the transaction must still reach a terminal state (its nonce is consumed),
            // and internals must not leak towards the wallet.
            // The class, never the message and never the stack trace: this failure
            // can come from a TrustEvaluator or StatusChecker the integrator wrote,
            // around data belonging to the person being verified. A crash is not a
            // licence to print what it was holding.
            logger.log(
                System.Logger.Level.ERROR,
                "verification pipeline failure (${failure.javaClass.name})",
            )
            FlowOutcome.Rejected(RejectionReason.INTERNAL_ERROR, "verification pipeline failure")
        }
    }

/** Whether an outcome may still be recorded: the nonce is consumed and nothing has been. */
private fun isRecordable(transaction: Transaction): Boolean =
    transaction.state == TransactionState.PRESENTED && transaction.outcome == null

/**
 * Whether the call that put [codeHash] in its update is the one that recorded the outcome, from
 * the value that update [replaced]: it was still recordable, or an earlier attempt had
 * committed this call's own code before the store threw.
 */
private fun recordedByThisCall(
    replaced: Transaction,
    codeHash: String?,
): Boolean = isRecordable(replaced) || codeHash != null && replaced.responseCodeHash == codeHash

/**
 * The life of a transaction, from [open] to the last read of its outcome: the nonce that is
 * accepted once, the outcome that is recorded once, the poll token and the response code, and
 * expiry on every path. How the request travels and what the credential is stay with the
 * flow, which gives [handleWalletResponse] the function that judges a response.
 */
internal class TransactionLifecycle(
    private val store: TransactionStore,
    private val clock: Clock,
    private val timeToLive: Duration,
    /** Where a same-device user is sent back, or null for a flow without that mode. */
    private val sameDeviceCallbackBase: String?,
    /** The flow's own, so that a failure is still logged under the public class's logger name. */
    private val logger: System.Logger,
    private val kind: TransactionKind,
) {
    /**
     * Stores a new transaction for [request], with its own nonce and id, and returns its id
     * with the token that reads its outcome. A request of another [kind] is refused, and so is
     * a same-device one without a callback: its user could never come back.
     */
    fun open(
        request: PresentationRequest,
        mode: FlowMode,
    ): Opened {
        require(kind.serves(request)) { "this flow does not serve this request" }
        require(mode == FlowMode.CROSS_DEVICE || sameDeviceCallbackBase != null) {
            "same-device transactions need a callback"
        }
        val id = TransactionId(randomToken(TRANSACTION_ID_BYTES) + kind.digest)
        val nonce = randomToken(NONCE_BYTES)
        val pollToken = PollToken(randomToken(POLL_TOKEN_BYTES))
        val now = clock.instant()
        store.put(
            Transaction(
                id = id,
                nonce = nonce,
                state = TransactionState.CREATED,
                createdAt = now,
                expiresAt = now.plus(timeToLive),
                request = request,
                pollTokenHash = secretHashOf(pollToken.value),
                mode = mode,
                responseEncryptionKey = kind.newResponseKey?.invoke(),
            ),
        )
        return Opened(id, nonce, pollToken)
    }

    /** What [open] hands to the flow. */
    class Opened(
        val id: TransactionId,
        /** For the request, and only for a flow that sends it by value. */
        val nonce: String,
        val pollToken: PollToken,
    )

    /**
     * What [build] makes of [txId] while it still waits for a response, with the instant it was
     * found so; null when it is unknown, another flow's, expired or already answered.
     */
    fun <T : Any> whileOpen(
        txId: TransactionId,
        build: (Transaction, Instant) -> T,
    ): T? {
        val transaction = store.takeIf { isMintedShape(txId) }?.get(txId)?.takeIf(::isOurs)
        // After the read, so that a store sweeping at its own later instant is not behind it.
        val now = clock.instant()
        return when {
            transaction == null -> null
            // Every call that finds the transaction expired redacts it: see Transaction.
            isOver(transaction, now) -> null.also { store.redactIfExpired(txId, now) }
            !isOpen(transaction) -> null
            else -> build(transaction, now)
        }
    }

    /**
     * [VerificationFlow.handleWalletResponse]: the first response to an open transaction
     * consumes its nonce, is judged by [verify] and has its outcome recorded. A wallet's error
     * is recorded without calling [verify], and an expired transaction's nonce is not consumed.
     *
     * [verify] gets the transaction as it was before the nonce was consumed, with its
     * decryption key; it ends a response with [flowReject], and whatever else it throws is an
     * internal error.
     */
    fun handleWalletResponse(
        txId: TransactionId,
        body: DirectPostBody,
        verify: (Transaction) -> VerificationResult,
    ): HandledResponse {
        val now = clock.instant()
        // An expired transaction's nonce is not consumed: nothing may complete it any more.
        val before =
            store
                .takeIf { isMintedShape(txId) }
                ?.compareAndUpdate(txId) { current ->
                    if (isOurs(current) && isOpen(current) && !isOver(current, now)) {
                        // The decryption key leaves the store with the nonce: this call decrypts
                        // with the copy it holds, and no later response could be accepted anyway.
                        current.copy(state = TransactionState.PRESENTED, responseEncryptionKey = null)
                    } else {
                        current
                    }
                }?.takeIf(::isOurs) ?: return HandledResponse(FlowOutcome.Unknown)
        val walletError = body.parameters["error"]?.let { walletErrorOf(it, body.parameters["error_description"]) }
        return when {
            // Expiry first, whatever was posted. An error is still acknowledged to the wallet
            // (OpenID4VP §8.2), but it no longer becomes the transaction's outcome: the fourth
            // internal review found an error on an expired, not yet swept transaction
            // recorded as terminal, so that the checkout read "wallet error" where a valid
            // presentation next to it read "unknown". Both now read Expired.
            isOver(before, now) -> {
                store.redactIfExpired(txId, now)
                HandledResponse(walletError ?: FlowOutcome.Expired)
            }
            // OpenID4VP §8.2: an authorization ERROR response sent in clear is always
            // acknowledged; an encrypted one needs the key the first response took. It grants
            // nothing, so its state does not matter — and `record` refuses to clobber an outcome
            // that was already reached.
            walletError != null -> record(txId, before, walletError)
            !isOpen(before) ->
                HandledResponse(FlowOutcome.Rejected(RejectionReason.REPLAY, "transaction nonce already consumed"))
            else -> record(txId, before, outcomeOf { verify(before) })
        }
    }

    /** [VerificationFlow.awaitOutcome]. */
    fun awaitOutcome(
        txId: TransactionId,
        pollToken: PollToken,
    ): FlowOutcome {
        val found =
            store.takeIf { isMintedShape(txId) }?.get(txId)?.takeIf(::isOurs) ?: return FlowOutcome.Unknown
        // Read after the store has answered, which may take long: what it found in time is not
        // handed out late.
        val now = clock.instant()
        // Expiry is checked FIRST, here as on every other path, and redacts the entry
        // whoever asks. It used to come after the recorded outcome, which was returned as it
        // stood: the redaction was left to the store, so a store keeping entries past the
        // flow's time to live — a longer TTL of its own, a periodic cleanup — kept the claims
        // readable as long as it kept them.
        val expired = found.isExpired(now)
        val transaction = if (expired) store.redactIfExpired(txId, now) ?: found.redactedForExpiry() else found
        // A wrong token and an unknown id answer alike: the read is no oracle for which ids
        // exist, and the id alone — public, in the QR — reads nothing.
        return when {
            !secretsEqual(transaction.pollTokenHash, secretHashOf(pollToken.value)) -> FlowOutcome.Unknown
            expired -> expiredAnswerFor(transaction)
            // Same-device: the transaction is complete only when the user-agent has come
            // back through the response-code exchange (WP_094) — pending until then.
            transaction.mode == FlowMode.SAME_DEVICE && transaction.outcome != null && !transaction.returned ->
                FlowOutcome.Pending
            transaction.outcome != null -> transaction.outcome
            else -> FlowOutcome.Pending
        }
    }

    /** [VerificationFlow.consumeResponseCode]. */
    fun consumeResponseCode(
        txId: TransactionId,
        code: String,
    ): PollToken? {
        if (code.isBlank() || !isMintedShape(txId)) return null
        val now = clock.instant()

        // The code must belong to THIS transaction: presenting another transaction's code
        // here leaves it untouched, so its own return leg still works.
        fun redeemable(transaction: Transaction) =
            isOurs(transaction) &&
                !transaction.isExpired(now) &&
                transaction.responseCodeHash?.let { secretsEqual(it, secretHashOf(code)) } == true
        // Decided from the value the store replaced, not from a variable the update function
        // set: a store may run that function and then not commit its result — an optimistic
        // store whose entry was removed in between returns null — and a side effect of the
        // function would then report a consumption that never happened.
        //
        // The read right moves to the user-agent that came back with the code: the token
        // issued at start — held by whoever STARTED the transaction, who in a session
        // fixation is not the person whose wallet answered — stops reading anything.
        val reader = PollToken(randomToken(POLL_TOKEN_BYTES))
        val previous =
            store.compareAndUpdate(txId) { current ->
                when {
                    redeemable(current) ->
                        current.copy(
                            responseCodeHash = null,
                            returned = true,
                            pollTokenHash = secretHashOf(reader.value),
                        )
                    // Every call that finds the transaction expired redacts it: see Transaction.
                    isOurs(current) && current.isExpired(now) -> current.redactedForExpiry()
                    else -> current
                }
            }
        return reader.takeIf { previous != null && redeemable(previous) }
    }

    /**
     * Whether [transaction] is of this flow's [kind] and, when its id has the shape [open]
     * generates, ends with this flow's digest. One whose id has the shorter, older shape is
     * judged by its kind alone: a transaction opened before ids carried a digest is still
     * served. Every path asks, and one that is not ours is left exactly as it is and answered as
     * unknown: two flows may share a store, and neither may spend the nonce of the other's
     * transactions, end them or read them, nor decide them under its own trust and status rules.
     */
    private fun isOurs(transaction: Transaction): Boolean {
        val id = transaction.id.value
        val generated = id.length == GENERATED_ID_LENGTH && id.all(::isBase64UrlChar)
        return kind.serves(transaction.request) && (!generated || id.endsWith(kind.digest))
    }

    private fun isOver(
        transaction: Transaction,
        now: Instant,
    ): Boolean = transaction.isExpiredOrRedacted(now, keyed = kind.newResponseKey != null)

    /** What [verify] came to: its result, or the rejection its failure stands for. */
    private fun outcomeOf(verify: () -> VerificationResult): FlowOutcome =
        runCatching {
            when (val result = verify()) {
                is VerificationResult.Verified -> FlowOutcome.Verified(result.claims)
                is VerificationResult.Rejected -> FlowOutcome.Rejected(result.reason, result.detail)
            }
        }.getOrElse { outcomeOfFailure(it, logger) }

    /**
     * Records [outcome] as the transaction's and returns what the wallet is answered: the
     * outcome, and its same-device redirect, if any.
     *
     * Only the call that consumed the nonce ([before] was open) records, once; a later
     * error is acknowledged without touching anything. The response code is minted HERE, in
     * the same atomic update that records the outcome, and handed back from this call's own
     * values: nothing is read back through [TransactionStore.get], which on a store reading
     * from a replica need not see the update yet, and nothing depends on the stored outcome
     * being equal to this one.
     *
     * A transaction that expired while its response was being verified — a slow status list,
     * a slow trust evaluator — is not recorded: its redaction is stored instead, and the
     * answer is Expired (an error is still acknowledged). The fourth internal review's
     * follow-up found the outcome, claims and all, written into the expired entry, to stay
     * there until something next read it. The same answer is owed when the store has removed
     * the expired entry in the meantime: there is nothing to record into, and no claim leaves.
     *
     * An update the store throws from is tried again (see [retried]), by the time of the new
     * attempt: the transaction may have expired since. The store may have committed it before
     * throwing: an entry holding the hash of this call's own code was recorded by this call,
     * which still hands the redirect back.
     *
     * The clock is read again once the update has returned. The transaction may expire, and
     * the store redact it, between the last reading and the update, which then writes the
     * outcome into an entry the store will not redact again: this call does it.
     */
    private fun record(
        txId: TransactionId,
        before: Transaction,
        outcome: FlowOutcome,
    ): HandledResponse {
        // A replayed response must not clobber the first, recorded outcome.
        if (!isOpen(before)) return HandledResponse(outcome)
        var now = Instant.MIN
        val code = responseCodeFor(before.mode, outcome)
        val codeHash = code?.let(::secretHashOf)
        val state = if (outcome is FlowOutcome.Verified) TransactionState.VERIFIED else TransactionState.REJECTED

        val previous =
            retried {
                val attempted = maxOf(now, clock.instant())
                now = attempted
                store.compareAndUpdate(txId) { current ->
                    when {
                        !isRecordable(current) -> current
                        current.isExpired(attempted) -> current.redactedForExpiry()
                        else -> current.copy(state = state, outcome = outcome, responseCodeHash = codeHash)
                    }
                }
            }
        // Never before an earlier reading: if the clock was set back in between, what an update
        // took for expired is expired here too.
        val afterwards = maxOf(now, clock.instant())
        return when {
            (previous ?: before).isExpired(afterwards) -> {
                store.redactIfExpired(txId, afterwards)
                HandledResponse(answerAfterExpiry(outcome))
            }
            previous == null || !recordedByThisCall(previous, codeHash) -> HandledResponse(outcome)
            // The session id travels as the last path segment, the code as the query: the
            // callback can then reject an unknown session apart from an invalid code.
            else -> HandledResponse(outcome, code?.let { "$sameDeviceCallbackBase/${txId.value}?response_code=$it" })
        }
    }

    /** A fresh response code when [outcome] sends the user back to the callback, or null. */
    private fun responseCodeFor(
        mode: FlowMode,
        outcome: FlowOutcome,
    ): String? {
        val sentBack = sameDeviceCallbackBase != null && mode == FlowMode.SAME_DEVICE && earnsReturnTicket(outcome)
        return if (sentBack) randomToken(RESPONSE_CODE_BYTES) else null
    }

    private companion object {
        /** 32 random bytes -> 43 base64url chars, above the 32-char minimum of the profile. */
        private const val NONCE_BYTES = 32

        /** The same-device response_code is a bearer return ticket: same entropy as the nonce. */
        private const val RESPONSE_CODE_BYTES = 32

        /** The right to read an outcome: same entropy again. */
        private const val POLL_TOKEN_BYTES = 32
    }
}
