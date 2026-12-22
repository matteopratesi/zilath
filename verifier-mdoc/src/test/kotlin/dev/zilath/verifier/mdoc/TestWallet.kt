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

import dev.zilath.verifier.core.MdocRequestBinding
import kotlinx.coroutines.runBlocking
import org.multipaz.asn1.ASN1Integer
import org.multipaz.cbor.Bstr
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.CborArray
import org.multipaz.cbor.CborMap
import org.multipaz.cbor.DataItem
import org.multipaz.cbor.Tagged
import org.multipaz.cbor.Tstr
import org.multipaz.cbor.buildCborArray
import org.multipaz.cbor.buildCborMap
import org.multipaz.cbor.toDataItem
import org.multipaz.cose.Cose
import org.multipaz.cose.CoseLabel
import org.multipaz.cose.CoseMac0
import org.multipaz.cose.CoseSign1
import org.multipaz.cose.toCoseLabel
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.X500Name
import org.multipaz.crypto.X509Cert
import org.multipaz.crypto.X509CertChain
import org.multipaz.crypto.X509KeyUsage
import org.multipaz.crypto.buildX509Cert
import org.multipaz.mdoc.devicesigned.buildDeviceNamespaces
import org.multipaz.mdoc.issuersigned.IssuerNamespaces
import org.multipaz.mdoc.issuersigned.buildIssuerNamespaces
import org.multipaz.mdoc.mso.MobileSecurityObject
import java.util.Base64
import kotlin.time.Instant

/** Where a test puts the issuer's `x5chain`. */
internal enum class X5chainPlace { UNPROTECTED, PROTECTED, BOTH, NONE }

/** How the device authenticates a document. */
internal enum class DeviceAuthKind { SIGNATURE, MAC, SIGNATURE_AND_MAC, NONE }

/**
 * Plays the wallet: builds a DeviceResponse with one Proof of Age document, signed by an issuer
 * key and a device key generated for the test, bound to [binding] and a nonce. Every parameter
 * that a test may want wrong can be set; the defaults give a response a verifier should accept.
 *
 * The document is assembled field by field rather than with Multipaz' response builder, which
 * refuses the inconsistent headers some tests need.
 */
internal class TestWallet(
    private val issuerCurve: EcCurve = EcCurve.P256,
) {
    private val issuerKey = runBlocking { AsymmetricKey.anonymous(Crypto.createEcPrivateKey(issuerCurve)) }

    /** The issuer's certificate, self-signed, as AltID's Table 13 is. */
    val issuerCertificate: X509Cert =
        runBlocking {
            val subject = X500Name.fromName("CN=Test PoA Issuer,O=Test,C=DK")
            buildX509Cert(
                publicKey = issuerKey.publicKey,
                signingKey = issuerKey,
                serialNumber = ASN1Integer(1L),
                subject = subject,
                issuer = subject,
                validFrom = CERTIFICATE_FROM,
                validUntil = CERTIFICATE_UNTIL,
            ) {
                setKeyUsage(setOf(X509KeyUsage.DIGITAL_SIGNATURE))
            }
        }

    @Suppress("LongParameterList") // test factory: every parameter is an independent, defaulted axis
    fun deviceResponse(
        binding: MdocRequestBinding,
        nonce: String,
        issuerAlgorithm: DataItem? = curveAlgorithm(issuerCurve),
        x5chain: X5chainPlace = X5chainPlace.UNPROTECTED,
        x5chainValue: DataItem = X509CertChain(listOf(issuerCertificate)).toDataItem(),
        deviceCurve: EcCurve = EcCurve.P256,
        deviceAlgorithm: DataItem? = curveAlgorithm(deviceCurve),
        deviceAuth: DeviceAuthKind = DeviceAuthKind.SIGNATURE,
    ): CborMap =
        runBlocking {
            val deviceKey = AsymmetricKey.anonymous(Crypto.createEcPrivateKey(deviceCurve))
            val issuerNamespaces =
                buildIssuerNamespaces {
                    addNamespace(binding.docType) { addDataElement("age_over_18", true.toDataItem()) }
                }
            val mso = mso(binding.docType, issuerNamespaces, deviceKey)
            val issuerSigned =
                buildCborMap {
                    put("nameSpaces", issuerNamespaces.toDataItem())
                    put("issuerAuth", issuerAuth(mso, issuerAlgorithm, x5chain, x5chainValue))
                }
            val document =
                buildCborMap {
                    put("docType", binding.docType)
                    put("issuerSigned", issuerSigned)
                    if (deviceAuth != DeviceAuthKind.NONE) {
                        put("deviceSigned", deviceSigned(binding, nonce, deviceKey, deviceAlgorithm, deviceAuth))
                    }
                }
            buildCborMap {
                put("version", "1.0")
                put("documents", buildCborArray { add(document) })
                put("status", 0)
            } as CborMap
        }

    private suspend fun mso(
        docType: String,
        issuerNamespaces: IssuerNamespaces,
        deviceKey: AsymmetricKey,
    ) = MobileSecurityObject(
        version = "1.0",
        docType = docType,
        signedAt = SIGNED_AT,
        validFrom = SIGNED_AT,
        validUntil = VALID_UNTIL,
        expectedUpdate = null,
        digestAlgorithm = Algorithm.SHA256,
        valueDigests = issuerNamespaces.getValueDigests(Algorithm.SHA256),
        deviceKey = deviceKey.publicKey,
    )

    private suspend fun issuerAuth(
        mso: MobileSecurityObject,
        algorithm: DataItem?,
        x5chain: X5chainPlace,
        x5chainValue: DataItem,
    ): DataItem {
        val x5chainHeader: Map<CoseLabel, DataItem> = mapOf(Cose.COSE_LABEL_X5CHAIN.toCoseLabel to x5chainValue)
        val inProtected = x5chain == X5chainPlace.PROTECTED || x5chain == X5chainPlace.BOTH
        val inUnprotected = x5chain == X5chainPlace.UNPROTECTED || x5chain == X5chainPlace.BOTH
        val protectedX5chain = if (inProtected) x5chainHeader else emptyMap()
        return Cose
            .coseSign1Sign(
                signingKey = issuerKey,
                message = taggedCbor(mso.toDataItem()),
                includeMessageInPayload = true,
                protectedHeaders = algorithmHeader(algorithm) + protectedX5chain,
                unprotectedHeaders = if (inUnprotected) x5chainHeader else emptyMap(),
            ).withAlgorithmOnlyIfGiven(algorithm)
            .toDataItem()
    }

    /** `deviceSigned`, signed over the `DeviceAuthentication` of this session, laid out as Multipaz lays it out. */
    private suspend fun deviceSigned(
        binding: MdocRequestBinding,
        nonce: String,
        deviceKey: AsymmetricKey,
        algorithm: DataItem?,
        kind: DeviceAuthKind,
    ): DataItem {
        val deviceNamespaces = Tagged(Tagged.ENCODED_CBOR, Bstr(Cbor.encode(buildDeviceNamespaces { }.toDataItem())))
        val deviceAuthentication =
            buildCborArray {
                add("DeviceAuthentication")
                add(sessionTranscript(binding.clientId, nonce, null, binding.responseUri))
                add(binding.docType)
                add(deviceNamespaces)
            }
        val signature =
            Cose
                .coseSign1Sign(deviceKey, taggedCbor(deviceAuthentication), false, algorithmHeader(algorithm))
                .withAlgorithmOnlyIfGiven(algorithm)
        val mac = CoseMac0(algorithmHeader(HMAC_SHA256.toDataItem()), emptyMap(), ByteArray(32), null)
        return buildCborMap {
            put("nameSpaces", deviceNamespaces)
            put(
                "deviceAuth",
                buildCborMap {
                    if (kind != DeviceAuthKind.MAC) put("deviceSignature", signature.toDataItem())
                    if (kind != DeviceAuthKind.SIGNATURE) put("deviceMac", mac.toDataItem())
                },
            )
        }
    }

    /** `#6.24(bstr .cbor item)`, encoded. */
    private fun taggedCbor(item: DataItem): ByteArray =
        Cbor.encode(Tagged(Tagged.ENCODED_CBOR, Bstr(Cbor.encode(item))))

    private fun algorithmHeader(algorithm: DataItem?): Map<CoseLabel, DataItem> =
        if (algorithm == null) emptyMap() else mapOf(Cose.COSE_LABEL_ALG.toCoseLabel to algorithm)

    /**
     * Multipaz writes the key's algorithm into a protected header that has none, so a signature
     * asked for with no algorithm gets its `alg` taken out again. The signature no longer matches
     * the header, which no check before the signatures looks at.
     */
    private fun CoseSign1.withAlgorithmOnlyIfGiven(algorithm: DataItem?): CoseSign1 =
        if (algorithm != null) this else copy(protectedHeaders = protectedHeaders - Cose.COSE_LABEL_ALG.toCoseLabel)

    companion object {
        val SIGNED_AT: Instant = Instant.parse("2026-12-18T00:00:00Z")
        val VALID_UNTIL: Instant = Instant.parse("2027-01-17T00:00:00Z")
        val CERTIFICATE_FROM: Instant = Instant.parse("2026-01-01T00:00:00Z")
        val CERTIFICATE_UNTIL: Instant = Instant.parse("2029-01-01T00:00:00Z")

        /** COSE `alg` of HMAC 256/256, the MAC of ISO/IEC 18013-5 device authentication. */
        const val HMAC_SHA256 = 5

        /** The COSE `alg` that goes with [curve]: ES256, ES384 or ES512. */
        fun curveAlgorithm(curve: EcCurve): DataItem =
            when (curve) {
                EcCurve.P384 -> -35
                EcCurve.P521 -> -36
                else -> -7
            }.toDataItem()
    }
}

/** The response as a `vp_token` carries it: base64url without padding. */
internal fun DataItem.base64Url(): String = Base64.getUrlEncoder().withoutPadding().encodeToString(Cbor.encode(this))

/** A copy of this map with [member] set to [value], or removed when [value] is null. */
internal fun CborMap.with(
    member: String,
    value: DataItem?,
): CborMap {
    val items = LinkedHashMap(items)
    if (value == null) items.remove(Tstr(member)) else items[Tstr(member)] = value
    return CborMap(items, false)
}

/** A copy of this DeviceResponse whose one document is changed by [change]. */
internal fun CborMap.withDocument(change: (CborMap) -> CborMap): CborMap {
    val document = (items.getValue(Tstr("documents")) as CborArray).items.single() as CborMap
    return with("documents", CborArray(mutableListOf(change(document)), false))
}
