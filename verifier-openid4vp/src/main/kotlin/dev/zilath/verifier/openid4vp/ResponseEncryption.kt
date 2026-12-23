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

import com.nimbusds.jose.JWEAlgorithm
import com.nimbusds.jose.JWEHeader
import com.nimbusds.jose.JWEObject
import com.nimbusds.jose.crypto.ECDHDecrypter
import com.nimbusds.jose.jwk.Curve
import com.nimbusds.jose.jwk.ECKey
import com.nimbusds.jose.jwk.KeyUse
import com.nimbusds.jose.jwk.gen.ECKeyGenerator
import com.nimbusds.jose.util.Base64URL
import dev.zilath.verifier.core.RejectionReason
import kotlinx.serialization.json.JsonObject

/*
 * Response encryption (`direct_post.jwt`): what the RP advertises in its metadata and
 * the ONLY thing its response endpoint accepts back. Advertisement and enforcement read
 * the same constants so they cannot drift apart.
 */

internal const val RESPONSE_ENCRYPTION_ALG = "ECDH-ES"
internal const val RESPONSE_ENCRYPTION_ENC = "A256GCM"

/** The `enc` values the RP advertises — and the only ones the response endpoint accepts. */
internal val ACCEPTED_RESPONSE_ENCS = listOf(RESPONSE_ENCRYPTION_ENC, "A128GCM")

/**
 * Decrypts the `direct_post.jwt` response JWE with the key [transactionKey] of its
 * transaction, or with the RP's static key when one is configured as a fallback.
 *
 * The JWE `kid`, when present, must name one of those two keys (OpenID4VP 1.0 §8.3: the
 * wallet MUST echo the kid of the key it selected); before the fourth internal review a
 * foreign kid was never looked at. An absent kid stays accepted — wallets that omit it
 * exist, and decryption proves the key anyway.
 *
 * The plaintext is the response object, or a compact JWS whose payload is: what a wallet sends
 * when it honours the `authorization_signed_response_alg` of the federation metadata. Its
 * signature is NOT verified, and nothing the flow relies on would be proven by it: a response
 * is bound to its transaction by the key it is encrypted to, its `state`, and the nonce and
 * audience the key binding JWT inside the presentation is signed over. One level only: a
 * payload that is itself a JWS is not a response object. The protected header of the JWE and
 * the response object are both held to [checkResponseJsonShape] before they are parsed.
 */
internal fun decryptWalletResponse(
    jwe: String,
    config: RelyingPartyConfiguration,
    transactionKey: ECKey?,
): JsonObject {
    checkResponseJsonShape(Base64URL(jwe.substringBefore('.')).decodeToString())
    val header = jweHeaderOf(jwe)
    checkResponseEncryptionHeader(header)
    val kid = header.keyID
    val candidates =
        listOfNotNull(transactionKey, config.keys.responseEncryptionKey)
            .filter { kid == null || it.keyID == kid }
    if (candidates.isEmpty()) flowReject(RejectionReason.MALFORMED, "response JWE kid names no key of this transaction")
    val plaintext =
        candidates.firstNotNullOfOrNull { key -> plaintextOrNull(jwe, key) }
            ?: flowReject(RejectionReason.MALFORMED, "wallet response cannot be decrypted")
    return responseObjectOf(plaintext)
}

private fun jweHeaderOf(jwe: String): JWEHeader =
    try {
        JWEObject.parse(jwe).header
    } catch (ignored: Exception) {
        flowReject(RejectionReason.MALFORMED, "wallet response is not a JWE")
    }

/** What [jwe] decrypts to with [key], or null when it does not. */
private fun plaintextOrNull(
    jwe: String,
    key: ECKey,
): String? =
    try {
        // A fresh parse per key: a failed decryption must leave nothing behind.
        val jweObject = JWEObject.parse(jwe)
        jweObject.decrypt(ECDHDecrypter(key))
        jweObject.payload.toString()
    } catch (ignored: Exception) {
        null
    }

/** The response object in a decrypted [plaintext]: see [decryptWalletResponse]. */
private fun responseObjectOf(plaintext: String): JsonObject {
    val text =
        if (COMPACT_JWS.matches(plaintext)) {
            Base64URL(plaintext.split('.')[1]).decodeToString()
        } else {
            plaintext
        }
    checkResponseJsonShape(text)
    return jsonOrNull(text) as? JsonObject
        ?: flowReject(RejectionReason.MALFORMED, "wallet response is not a JSON object")
}

/** RFC 7515 §7.1: header, payload and signature in base64url; the signature is empty when `alg` is `none`. */
private val COMPACT_JWS = Regex("[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]*")

/**
 * A fresh encryption key for one transaction: P-256 for ECDH-ES, with a random kid so that
 * the kid itself links nothing across transactions.
 */
internal fun newTransactionEncryptionKey(): ECKey =
    ECKeyGenerator(Curve.P_256)
        .keyID(randomToken(TRANSACTION_KEY_ID_BYTES))
        .keyUse(KeyUse.ENCRYPTION)
        .algorithm(JWEAlgorithm.ECDH_ES)
        .generate()

private const val TRANSACTION_KEY_ID_BYTES = 16

/**
 * What the RP advertises is what it accepts: direct ECDH-ES with an AES-GCM content key,
 * no compression. [ECDHDecrypter] would take more — key-wrapping variants, CBC modes,
 * `zip: DEF` — and every alternative accepted here is surface the advertised metadata
 * says does not exist. Compression in particular is refused because a compressed payload
 * on an unauthenticated endpoint is a decompression bomb with a stamp on it; no wallet is
 * ever asked to compress.
 */
private fun checkResponseEncryptionHeader(header: JWEHeader) {
    if (header.algorithm?.name != RESPONSE_ENCRYPTION_ALG) {
        flowReject(RejectionReason.MALFORMED, "response JWE alg is not $RESPONSE_ENCRYPTION_ALG")
    }
    if (header.encryptionMethod?.name !in ACCEPTED_RESPONSE_ENCS) {
        flowReject(RejectionReason.MALFORMED, "response JWE enc is not an accepted method")
    }
    if (header.compressionAlgorithm != null) {
        flowReject(RejectionReason.MALFORMED, "response JWE must not be compressed")
    }
}
