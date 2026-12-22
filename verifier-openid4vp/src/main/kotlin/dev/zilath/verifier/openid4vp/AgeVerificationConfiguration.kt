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
import dev.zilath.verifier.core.StatusChecker
import dev.zilath.verifier.core.TrustEvaluator
import java.net.URI
import java.time.Duration

/**
 * What a relying party needs to ask for a Proof of Age with [AgeVerificationFlow]: where the
 * wallet posts its answer, and whom to trust as an issuer. No key and no certificate of its own:
 * the Age Verification Profile neither signs the request nor encrypts the response.
 */
data class AgeVerificationConfiguration(
    /**
     * Base of the wallet response endpoint, an `https` URL without a query, a fragment or a
     * final slash: the transaction id is appended as a path segment. The whole is also all the
     * wallet knows of who is asking, since the profile's `client_id` is `redirect_uri:` before it.
     *
     * Only the canonical form is taken: scheme and host in lower case, no user, no port 443, no
     * empty, `.` or `..` segment, anything beyond ASCII percent-encoded. The device signs the URL
     * as text, so a wallet that wrote it back another way would sign something else.
     */
    val responseUriBase: String,
    val trustEvaluator: TrustEvaluator,
    /**
     * What the link starts with, up to the `?`. The profile makes `av://` the scheme every
     * age verification app has to support (Annex A). No app owns it, so any other on the phone
     * may take the request; the app link of a wallet that has one can stand in for it. `http` is
     * refused: a phone without the app would send the request in clear.
     */
    val authorizationEndpoint: String = DEFAULT_AUTHORIZATION_ENDPOINT,
    /**
     * Handed to the verifier, which decides whether to ask it. `verifier-mdoc` never does: it
     * rejects a document that carries a status. The default knows no status, and a verifier
     * that asks rejects what is not known to be valid.
     */
    val statusChecker: StatusChecker = StatusChecker { _, _ -> CredentialStatus.UNKNOWN },
    /**
     * How long a transaction lives: the window in which its link can be answered, and the bound
     * on the disclosed elements, as in [RelyingPartyConfiguration.transactionTimeToLive]. At
     * most [RelyingPartyConfiguration.MAX_TIME_TO_LIVE].
     */
    val transactionTimeToLive: Duration = RelyingPartyConfiguration.DEFAULT_TIME_TO_LIVE,
    /** The largest wallet response body, in characters, the flow will decode. */
    val maxWalletResponseLength: Int = RelyingPartyConfiguration.DEFAULT_MAX_WALLET_RESPONSE_LENGTH,
) {
    init {
        require(responseUriBase == canonicalHttpsUrl(responseUriBase) && !responseUriBase.endsWith("/")) {
            "responseUriBase must be an https URL in canonical form, with no query, no fragment and no final slash"
        }
        require(AUTHORIZATION_ENDPOINT.matches(authorizationEndpoint)) {
            "authorizationEndpoint must be a scheme other than http and ://, with no query and no fragment"
        }
        require(maxWalletResponseLength > 0) { "maxWalletResponseLength must be positive" }
        requireValidTimeToLive(transactionTimeToLive)
    }

    companion object {
        const val DEFAULT_AUTHORIZATION_ENDPOINT = "av://"

        private val AUTHORIZATION_ENDPOINT = Regex("(?!(?i:http):)[A-Za-z][A-Za-z0-9+.-]*://[^?#\\s]*")
    }
}

/** What [url] is in canonical form once its query and fragment are gone, or null if it is no URL with a host. */
private fun canonicalHttpsUrl(url: String): String? =
    runCatching {
        val uri = URI(url)
        require(uri.port <= MAX_PORT)
        // normalize() keeps a `..` with nothing before it to climb from.
        require(".." !in uri.path.split('/'))
        val port = if (uri.port == HTTPS_PORT) -1 else uri.port
        URI("https", null, uri.host.lowercase(), port, uri.path, null, null).normalize().toASCIIString()
    }.getOrNull()

private const val HTTPS_PORT = 443
private const val MAX_PORT = 65_535
