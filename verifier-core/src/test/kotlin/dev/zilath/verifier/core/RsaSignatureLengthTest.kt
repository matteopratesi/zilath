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

import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.JWSHeader
import com.nimbusds.jose.crypto.RSASSASigner
import com.nimbusds.jose.jwk.RSAKey
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator
import com.nimbusds.jose.util.Base64URL
import com.nimbusds.jwt.JWTClaimsSet
import com.nimbusds.jwt.SignedJWT
import org.assertj.core.api.Assertions.assertThat
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.junit.jupiter.api.Test
import java.security.Security

@OptIn(InternalZilathApi::class)
class RsaSignatureLengthTest {
    /** A PSS signature whose first byte is zero: about one signature in 200 of those [key] makes. */
    private fun withLeadingZero(key: RSAKey): SignedJWT =
        generateSequence {
            SignedJWT(JWSHeader(JWSAlgorithm.PS256), JWTClaimsSet.Builder().subject("s").build())
                .apply { sign(RSASSASigner(key)) }
        }.first { it.signature.decode()[0] == 0.toByte() }

    private fun shortened(jwt: SignedJWT): SignedJWT {
        val parts = jwt.serialize().split('.')
        val signature = Base64URL(parts[2]).decode()
        return SignedJWT.parse("${parts[0]}.${parts[1]}.${Base64URL.encode(signature.copyOfRange(1, signature.size))}")
    }

    @Test
    fun `an rsa signature one byte short is refused whatever provider comes first`() {
        val key = RSAKeyGenerator(3072).generate()
        val keys = listOf(key.toPublicJWK())
        val whole = withLeadingZero(key)
        Security.insertProviderAt(BouncyCastleProvider(), 1)
        try {
            assertThat(verifiesWithAnyAcceptableKey(SignedJWT.parse(whole.serialize()), keys)).isTrue()
            assertThat(verifiesWithAnyAcceptableKey(shortened(whole), keys)).isFalse()
        } finally {
            Security.removeProvider(BouncyCastleProvider.PROVIDER_NAME)
        }
        assertThat(verifiesWithAnyAcceptableKey(SignedJWT.parse(whole.serialize()), keys)).isTrue()
    }
}
