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

import com.nimbusds.jose.util.Base64URL

/**
 * What binds an mdoc presentation to the request it answers (OpenID4VP 1.0 Appendix B.2.6.1),
 * besides [VerificationContext.expectedNonce], and what the document must be.
 */
data class MdocRequestBinding(
    /** The doctype the request asked for: DCQL `meta.doctype_value`. */
    val docType: String,
    /** The `client_id` exactly as the request carried it, prefix included. */
    val clientId: String,
    /** The `response_uri` of the request. */
    val responseUri: String,
    /**
     * Base64url JWK SHA-256 thumbprint of the response encryption key the request published;
     * null when the response is not encrypted, as under the Age Verification Profile.
     */
    val responseEncryptionKeyThumbprint: String? = null,
) {
    init {
        require(docType.isNotBlank()) { "the doctype must not be blank" }
        require(clientId.isNotBlank()) { "the client id must not be blank" }
        require(responseUri.isNotBlank()) { "the response uri must not be blank" }
        if (responseEncryptionKeyThumbprint != null) {
            // A JWK thumbprint (RFC 7638) is a SHA-256 digest, base64url without padding.
            require(
                BASE64URL_SHA256.matches(responseEncryptionKeyThumbprint) &&
                    Base64URL.encode(Base64URL(responseEncryptionKeyThumbprint).decode()).toString() ==
                    responseEncryptionKeyThumbprint,
            ) { "the response encryption key thumbprint must be a base64url SHA-256 digest" }
        }
    }

    private companion object {
        /** 32 bytes are 43 base64url characters; the round trip above refuses non-canonical trailing bits. */
        val BASE64URL_SHA256 = Regex("[A-Za-z0-9_-]{43}")
    }
}
