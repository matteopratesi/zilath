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

import java.net.InetAddress
import java.time.Duration

/**
 * An [HttpDocumentFetcher] that reaches loopback only and asks [resolve] for every name, for a
 * test of another module that needs to say what resolves and when.
 */
fun loopbackFetcher(
    totalTimeout: Duration,
    resolve: (String) -> List<InetAddress>,
): HttpDocumentFetcher =
    HttpDocumentFetcher(
        connectTimeout = totalTimeout,
        totalTimeout = totalTimeout,
        maxResponseBytes = HttpDocumentFetcher.DEFAULT_MAX_RESPONSE_BYTES,
        destinations = HttpDocumentFetcher.Destinations.LOOPBACK,
        sslContext = null,
        resolve = resolve,
    )
