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

import com.nimbusds.jose.jwk.ECKey
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test
import org.multipaz.cbor.Cbor

class SessionTranscriptTest {
    private fun hex(value: String): ByteArray =
        value
            .filterNot { it.isWhitespace() }
            .chunked(2)
            .map { it.toInt(16).toByte() }
            .toByteArray()

    private fun encoded(
        clientId: String,
        nonce: String,
        thumbprint: ByteArray?,
        responseUri: String,
    ): ByteArray = Cbor.encode(sessionTranscript(clientId, nonce, thumbprint, responseUri))

    @Test
    fun `the OpenID4VP 1_0 example transcript is reproduced byte for byte`() {
        // The JWK of the example in Appendix B.2.6.1, thumbprinted by Nimbus, the JOSE library
        // the rest of Zilath uses.
        val jwk =
            ECKey.parse(
                """{"kty":"EC","crv":"P-256","x":"DxiH5Q4Yx3UrukE2lWCErq8N8bqC9CHLLrAwLz5BmE0",
                   "y":"XtLM4-3h5o3HUH0MHVJV0kyq0iBlrBwlh8qEDMZ4-Pc","use":"enc","alg":"ECDH-ES","kid":"1"}""",
            )
        val thumbprint = jwk.computeThumbprint("SHA-256").decode()
        assertThat(thumbprint)
            .isEqualTo(hex("4283ec927ae0f208daaa2d026a814f2b22dca52cf85ffa8f3f8626c6bd669047"))

        val transcript =
            encoded(
                "x509_san_dns:example.com",
                "exc7gBkxjx1rdc9udRrveKvSsJIq80avlXeLHhGwqtA",
                thumbprint,
                "https://example.com/response",
            )

        assertThat(transcript)
            .isEqualTo(
                hex(
                    """83f6f682714f70656e494434565048616e646f7665725820048bc053c00442af9b8e
                    ed494cefdd9d95240d254b046b11b68013722aad38ac""",
                ),
            )
    }

    @Test
    fun `the Age Verification Profile form carries a null thumbprint and differs from the encrypted one`() {
        val clientId = "redirect_uri:https://shop.example/openid4vp/response/tx-1"
        val nonce = "n-0S6_WzA2Mj"
        val responseUri = "https://shop.example/openid4vp/response/tx-1"

        val withoutThumbprint = encoded(clientId, nonce, null, responseUri)
        val withThumbprint = encoded(clientId, nonce, ByteArray(32) { it.toByte() }, responseUri)

        // The structure is fixed: 83 (array of 3), f6 f6 (two nulls), 82 (array of 2),
        // 71 "OpenID4VPHandover", 58 20 (a 32-byte string): the SHA-256 of the handover info.
        val prefix = hex("83f6f682714f70656e494434565048616e646f7665725820")
        assertThat(withoutThumbprint).hasSize(prefix.size + 32)
        assertThat(withoutThumbprint.copyOfRange(0, prefix.size)).isEqualTo(prefix)
        assertThat(withoutThumbprint).isNotEqualTo(withThumbprint)
    }

    @Test
    fun `any of the three request parameters changes the transcript`() {
        val base = encoded("redirect_uri:https://a.example/r", "nonce", null, "https://a.example/r")

        assertThat(encoded("redirect_uri:https://b.example/r", "nonce", null, "https://a.example/r"))
            .isNotEqualTo(base)
        assertThat(encoded("redirect_uri:https://a.example/r", "other", null, "https://a.example/r"))
            .isNotEqualTo(base)
        assertThat(encoded("redirect_uri:https://a.example/r", "nonce", null, "https://b.example/r"))
            .isNotEqualTo(base)
    }
}
