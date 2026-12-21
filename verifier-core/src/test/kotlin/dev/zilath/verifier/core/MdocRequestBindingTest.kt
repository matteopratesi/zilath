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
package dev.zilath.verifier.core

import org.assertj.core.api.Assertions.assertThat
import org.assertj.core.api.Assertions.assertThatCode
import org.assertj.core.api.Assertions.assertThatThrownBy
import org.junit.jupiter.api.Test
import java.security.MessageDigest
import java.util.Base64

class MdocRequestBindingTest {
    private val thumbprint = sha256Thumbprint(byteArrayOf(1))

    private fun sha256Thumbprint(input: ByteArray): String =
        Base64.getUrlEncoder().withoutPadding().encodeToString(MessageDigest.getInstance("SHA-256").digest(input))

    private fun binding(
        docType: String = "eu.europa.ec.av.1",
        clientId: String = "x509_san_dns:verifier.example",
        responseUri: String = "https://verifier.example/response",
        thumbprint: String? = null,
    ) = MdocRequestBinding(docType, clientId, responseUri, thumbprint)

    @Test
    fun `a binding without a thumbprint is accepted`() {
        assertThat(binding().responseEncryptionKeyThumbprint).isNull()
    }

    @Test
    fun `a binding with a SHA-256 thumbprint is accepted`() {
        assertThat(binding(thumbprint = thumbprint).responseEncryptionKeyThumbprint).isEqualTo(thumbprint)
    }

    @Test
    fun `the thumbprint of the specification vector is accepted`() {
        // RFC 7638 section 3.1.
        assertThatCode { binding(thumbprint = "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs") }
            .doesNotThrowAnyException()
    }

    @Test
    fun `blank doctype, client id and response uri are refused`() {
        for (blank in listOf("", " ", "\t\n")) {
            assertThatThrownBy { binding(docType = blank) }.isInstanceOf(IllegalArgumentException::class.java)
            assertThatThrownBy { binding(clientId = blank) }.isInstanceOf(IllegalArgumentException::class.java)
            assertThatThrownBy { binding(responseUri = blank) }.isInstanceOf(IllegalArgumentException::class.java)
        }
    }

    @Test
    fun `a thumbprint that is not a base64url SHA-256 digest is refused`() {
        val wrong =
            listOf(
                "",
                " ",
                thumbprint.dropLast(1),
                thumbprint + "A",
                thumbprint + "=",
                thumbprint.replace('-', '+').replace('_', '/') + "=",
                thumbprint.take(42) + "!",
                // 43 characters whose last one has non-zero trailing bits: not canonical base64url.
                thumbprint.dropLast(1) + "B",
                Base64.getUrlEncoder().withoutPadding().encodeToString(ByteArray(20)),
                Base64.getUrlEncoder().withoutPadding().encodeToString(ByteArray(64)),
            )
        for (value in wrong) {
            assertThatThrownBy { binding(thumbprint = value) }
                .describedAs("thumbprint %s", value)
                .isInstanceOf(IllegalArgumentException::class.java)
        }
    }

    @Test
    fun `a context carries no mdoc binding by default`() {
        val ctx = testContext()
        assertThat(ctx.mdocBinding).isNull()
        assertThat(ctx.copy(mdocBinding = binding()).mdocBinding).isEqualTo(binding())
    }
}
