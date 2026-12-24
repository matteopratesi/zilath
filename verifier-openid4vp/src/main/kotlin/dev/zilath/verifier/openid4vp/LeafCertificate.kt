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
import java.time.Instant
import java.util.concurrent.ConcurrentHashMap

private val logger = System.getLogger(RpKeys::class.java.name)

/** The certificates already warned about, by their `x509_hash`: one per key configured. */
private val warned = ConcurrentHashMap.newKeySet<String>()

/**
 * Warns, once per certificate, when the leaf of [key]'s `x5c` is not valid at [now]. A wallet
 * that checks the chain refuses the request object, and nothing else here would say why. The
 * request is served all the same: a wallet that does not check keeps working.
 */
internal fun warnIfLeafNotValid(
    key: ECKey,
    now: Instant,
) {
    val leaf = key.parsedX509CertChain?.firstOrNull() ?: return
    val valid = !now.isBefore(leaf.notBefore.toInstant()) && !now.isAfter(leaf.notAfter.toInstant())
    if (!valid && warned.add(x509HashOf(key.x509CertChain.first()))) {
        logger.log(
            System.Logger.Level.WARNING,
            "the leaf certificate of the request signing key has expired or is not yet valid: " +
                "request objects still carry it",
        )
    }
}
