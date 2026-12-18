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

import org.multipaz.cbor.Bstr
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.CborArray
import org.multipaz.cbor.DataItem
import org.multipaz.cbor.Simple
import org.multipaz.cbor.Tstr
import java.security.MessageDigest

/**
 * The `SessionTranscript` an mdoc's device signature covers when the DeviceResponse travels over
 * OpenID4VP (OpenID4VP 1.0, Appendix B.2.6.1, the handover for requests not invoked through the
 * Digital Credentials API):
 *
 * `[null, null, ["OpenID4VPHandover", SHA-256(CBOR([clientId, nonce, jwkThumbprint, responseUri]))]]`
 *
 * It is what ties the document to the request it answers: a different nonce, `client_id` or
 * `response_uri` yields a different transcript, so the device signature of a response captured
 * for another session does not verify.
 *
 * @param clientId the `client_id` exactly as the request carried it, prefix included.
 * @param nonce the request nonce.
 * @param responseEncryptionKeyThumbprint the SHA-256 JWK thumbprint (RFC 7638) of the response
 *   encryption key the request published, as raw bytes; null when the response is not encrypted,
 *   as under the Age Verification Profile, and then encoded as CBOR null.
 * @param responseUri the `response_uri` of the request.
 */
internal fun sessionTranscript(
    clientId: String,
    nonce: String,
    responseEncryptionKeyThumbprint: ByteArray?,
    responseUri: String,
): DataItem {
    val handoverInfo =
        Cbor.encode(
            CborArray(
                mutableListOf(
                    Tstr(clientId),
                    Tstr(nonce),
                    responseEncryptionKeyThumbprint?.let { Bstr(it) } ?: Simple.NULL,
                    Tstr(responseUri),
                ),
            ),
        )
    val handoverHash = MessageDigest.getInstance("SHA-256").digest(handoverInfo)
    return CborArray(
        mutableListOf(
            Simple.NULL,
            Simple.NULL,
            CborArray(mutableListOf(Tstr("OpenID4VPHandover"), Bstr(handoverHash))),
        ),
    )
}
