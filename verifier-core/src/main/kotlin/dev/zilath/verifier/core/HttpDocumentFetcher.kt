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

import java.io.IOException
import java.net.InetAddress
import java.net.URI
import java.time.Duration
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocketFactory

/**
 * A [StatusListFetcher] that holds the network boundary the fetcher contracts leave to their
 * implementation, over the JDK's sockets and TLS. `HttpFederationFetcher`, in
 * `verifier-trust-itwallet`, puts the same boundary in front of a federation's documents.
 *
 * Before anything is sent, the URL must pass the library's shape rule
 * ([usableHttpsUriOrNull]) and its host must resolve only to globally routable addresses:
 * a single private, loopback or link-local address among them — link-local is where cloud
 * metadata services answer — and the fetch is refused. [destinations] can admit loopback as
 * well, for a federation or a status list served on the same machine in development, or admit
 * loopback alone; see [Destinations].
 *
 * The connection then goes to one of the addresses that were checked, and to nothing else:
 * the name is resolved once, so a resolver that changes its answer between the check and the
 * connection (DNS rebinding) has nothing to change. Over https the TLS session is still opened
 * for the name — its SNI, and the certificate verified against it.
 *
 * The request is one HTTP/1.1 GET of at most 8 KiB. It names itself `User-Agent: zilath`, asks
 * in `Accept` for a status list token while admitting any other type, and for the body as it
 * is; a server that compresses it with gzip all the same is read too, and no other content
 * coding. No redirect is followed: a redirect is a failure, also where the Token Status List
 * draft would let a status provider answer with one. A URL longer than a request may be is
 * refused before anything is done with it. At most 4 of the host's addresses are tried, of
 * both families when it has both, one after the other, each given [connectTimeout] to accept,
 * and none after one whose certificate is refused. The whole fetch — the
 * name lookup, the connections, the TLS handshake, the response — must complete within
 * [totalTimeout]: when that is over the socket is closed under whatever the fetch is waiting
 * for, so a server that sends a byte now and then, or stops reading, holds it no longer. A body
 * longer than [maxResponseBytes] is refused as it arrives, before it is held whole, and so is
 * a compressed one that inflates beyond it. Neither timeout may exceed one hour. Only a 200
 * is a document: 404 and 410 throw [DocumentNotFoundException], the server's answer that there
 * is no such document, and anything else throws an [IOException], as does a response this
 * fetcher would have to guess how to read.
 *
 * A lookup is not stopped when its fetch gives up on it: one that does not answer keeps its
 * thread until the resolver returns, whatever the fetch's deadline. So there is one lookup at a
 * time for a host, shared by the fetches that need it, and each fetcher runs at most
 * [MAX_CONCURRENT_LOOKUPS] of them at once: a fetch that finds them all taken is refused with
 * [LookupSlotsTakenException] rather than queued behind lookups that have outlived their
 * fetches. Whoever presents a credential chooses the names in it and can take them all, so the
 * hosts a `FederationTrustEvaluator` depends on do not share them: see [keepRoomFor].
 *
 * It connects directly and uses none of the JVM's proxy settings: a deployment that must
 * reach the internet through a proxy needs a fetcher of its own, and then the proxy's rules
 * are the boundary.
 *
 * [sslContext] replaces the JVM's default TLS trust, for a deployment whose documents are
 * served under a private CA.
 */
class HttpDocumentFetcher internal constructor(
    private val connectTimeout: Duration,
    private val totalTimeout: Duration,
    private val maxResponseBytes: Int,
    private val destinations: Destinations,
    sslContext: SSLContext?,
    private val resolve: (String) -> List<InetAddress>,
) : StatusListFetcher {
    /**
     * A fetcher with the given bounds: by default [DEFAULT_CONNECT_TIMEOUT],
     * [DEFAULT_TOTAL_TIMEOUT], [DEFAULT_MAX_RESPONSE_BYTES], [Destinations.PUBLIC] and the
     * JVM's TLS trust.
     */
    constructor(
        connectTimeout: Duration = DEFAULT_CONNECT_TIMEOUT,
        totalTimeout: Duration = DEFAULT_TOTAL_TIMEOUT,
        maxResponseBytes: Int = DEFAULT_MAX_RESPONSE_BYTES,
        destinations: Destinations = Destinations.PUBLIC,
        sslContext: SSLContext? = null,
    ) : this(connectTimeout, totalTimeout, maxResponseBytes, destinations, sslContext, ::resolveAll)

    /** The addresses a fetch may connect to; the name of the URL must resolve only to these. */
    enum class Destinations {
        /** Globally routable addresses only: the default, and the setting for production. */
        PUBLIC,

        /**
         * Loopback as well, for documents served on the same machine in development. A process
         * that shares its host with services of its own should not use it.
         */
        PUBLIC_AND_LOOPBACK,

        /**
         * Loopback only, for a federation that runs entirely on this machine — and the one
         * setting under which an `sslContext` that trusts every certificate still reaches
         * nothing beyond it.
         */
        LOOPBACK,
    }

    init {
        require(connectTimeout > Duration.ZERO) { "connectTimeout must be positive" }
        require(totalTimeout > Duration.ZERO) { "totalTimeout must be positive" }
        require(connectTimeout <= MAX_TIMEOUT) { "connectTimeout must be at most one hour" }
        require(totalTimeout <= MAX_TIMEOUT) { "totalTimeout must be at most one hour" }
        require(maxResponseBytes > 0) { "maxResponseBytes must be positive" }
    }

    private val tls: SSLSocketFactory = (sslContext ?: SSLContext.getDefault()).socketFactory

    private val lookups = NameLookups(resolve)

    /**
     * The body served at [uri], decoded as UTF-8. Throws [DocumentNotFoundException] on a 404
     * or a 410, and an [IOException] on any other failure — a refused destination among them.
     * Two of those are refusals that say nothing about the server, and have a type of their
     * own: [UnusableUrlException] and [LookupSlotsTakenException].
     */
    override fun fetch(uri: String): String = get(uri, STATUS_LIST_MEDIA_TYPE)

    /**
     * [fetch], with `Accept` naming [mediaType] instead of a status list token: for the
     * library's other documents.
     */
    @InternalZilathApi
    fun fetch(
        uri: String,
        mediaType: String,
    ): String = get(uri, mediaType)

    @OptIn(InternalZilathApi::class)
    private fun get(
        uri: String,
        mediaType: String,
    ): String {
        // Before anything reads the URL: writing it in ASCII, as the request does, normalizes it,
        // and the time that takes grows with the square of a run of combining marks. The ASCII
        // form is never shorter than the URL, so no request that fits is refused here.
        if (uri.length > MAX_REQUEST_BYTES) throw requestTooLong()
        val deadline = FetchDeadline(totalTimeout)
        val target =
            usableHttpsUriOrNull(uri) ?: throw UnusableUrlException("refused: not a URL this fetcher dereferences")
        val pinned = PinnedTarget(target, acceptedAddresses(target, deadline), mediaType)
        return documentOf(pinnedGet(pinned, tls, connectTimeout, deadline, maxResponseBytes))
    }

    private fun documentOf(response: PinnedResponse): String =
        when (val status = response.status) {
            HTTP_OK -> String(response.body ?: ByteArray(0), Charsets.UTF_8)
            HTTP_NOT_FOUND, HTTP_GONE -> throw DocumentNotFoundException("the server answered $status")
            else -> throw IOException("the server answered $status")
        }

    /**
     * Looks up the hosts a trust evaluator depends on apart from the names strangers choose,
     * so that these cannot use up the lookups those need: the hosts of [anchorId] and
     * [anchorFetchEndpoint], the anchor's fetch endpoint once it is known, for good; and those
     * of [memberUrls], from a chain that has validated up to the anchor, for as long as
     * [validFor]. An anchor's host always has a lookup of its own, which the members' cannot
     * take. Of the members' hosts, the 64 named last are kept.
     *
     * Only for URLs from a validated chain: a host named here before that would let whoever
     * presents a credential into the part of the lookups kept from them.
     */
    @InternalZilathApi
    fun keepRoomFor(
        anchorId: String,
        anchorFetchEndpoint: String?,
        memberUrls: Collection<String>,
        validFor: Duration,
    ) {
        val anchorHost = hostOf(anchorId) ?: return
        lookups.keepRoomForAnchor(anchorHost, anchorFetchEndpoint?.let(::hostOf))
        lookups.keepRoomForMembers(memberUrls.mapNotNull(::hostOf), validFor)
    }

    @OptIn(InternalZilathApi::class)
    private fun hostOf(url: String): String? = usableHttpsUriOrNull(url)?.let(::lookupNameOf)

    /** The addresses [target]'s host resolves to, once every one of them may be reached. */
    @OptIn(InternalZilathApi::class)
    private fun acceptedAddresses(
        target: URI,
        deadline: FetchDeadline,
    ): List<InetAddress> {
        val host = lookupNameOf(target)
        val addresses = lookups.addressesOf(host, deadline)
        if (addresses.isEmpty() || !addresses.all { isReachableDestination(it, destinations) }) {
            throw IOException("refused: ${boundedPrintable(host)} resolves to an address this fetcher does not reach")
        }
        return addresses
    }

    companion object {
        /** Five seconds to connect: the documents come from hosts the credential names. */
        val DEFAULT_CONNECT_TIMEOUT: Duration = Duration.ofSeconds(5)

        /** Ten seconds for the whole response, so that a slow host cannot stall a checkout. */
        val DEFAULT_TOTAL_TIMEOUT: Duration = Duration.ofSeconds(10)

        /**
         * One mebibyte. The production IT-Wallet federation documents in the test fixtures,
         * as served on 2026-09-24, run from 4 to 40 KB. A status list travels compressed, in a
         * token about 16/9 of its compressed size: raise this for an issuer whose list is
         * larger, since [OAuthStatusListChecker] accepts up to 16 MiB once decompressed.
         */
        const val DEFAULT_MAX_RESPONSE_BYTES: Int = 1 shl 20

        /**
         * How many name lookups one fetcher runs at once, not counting those of the hosts a trust
         * evaluator depends on; see the class documentation.
         */
        const val MAX_CONCURRENT_LOOKUPS: Int = 16
    }
}

/** Thrown by [HttpDocumentFetcher] when the server answers that there is no such document. */
class DocumentNotFoundException(
    message: String,
) : IOException(message)

/**
 * Thrown by [HttpDocumentFetcher] for a URL it does not dereference whatever the server would
 * answer: one outside the library's shape rule, or too long for a request.
 */
class UnusableUrlException(
    message: String,
) : IOException(message)

/**
 * Thrown by [HttpDocumentFetcher] when every name lookup it may run at once is taken. The fetch
 * was not attempted: this says that the fetcher is busy, and nothing about the server.
 */
class LookupSlotsTakenException(
    message: String,
    cause: Throwable? = null,
) : IOException(message, cause)

private fun resolveAll(host: String): List<InetAddress> = InetAddress.getAllByName(host).toList()

private const val HTTP_OK = 200

/** draft-ietf-oauth-status-list §8.1. */
private const val STATUS_LIST_MEDIA_TYPE = "application/statuslist+jwt"

private val MAX_TIMEOUT: Duration = Duration.ofHours(1)
private const val HTTP_NOT_FOUND = 404
private const val HTTP_GONE = 410
