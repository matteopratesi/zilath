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
import kotlinx.io.bytestring.ByteString
import org.multipaz.asn1.ASN1Integer
import org.multipaz.cbor.Bstr
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.CborArray
import org.multipaz.cbor.CborMap
import org.multipaz.cbor.DataItem
import org.multipaz.cbor.Simple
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
    val issuerCertificate: X509Cert = certificate()

    /** A self-signed certificate over the issuer's key, the one of [issuerCertificate] unless told otherwise. */
    fun certificate(
        keyUsage: Set<X509KeyUsage> = setOf(X509KeyUsage.DIGITAL_SIGNATURE),
        validFrom: Instant = CERTIFICATE_FROM,
        validUntil: Instant = CERTIFICATE_UNTIL,
    ): X509Cert =
        runBlocking {
            val subject = X500Name.fromName("CN=Test PoA Issuer,O=Test,C=DK")
            buildX509Cert(
                publicKey = issuerKey.publicKey,
                signingKey = issuerKey,
                serialNumber = ASN1Integer(1L),
                subject = subject,
                issuer = subject,
                validFrom = validFrom,
                validUntil = validUntil,
            ) {
                setKeyUsage(keyUsage)
            }
        }

    /**
     * [items] are the encoded `IssuerSignedItem`s the issuer signs the digests of, by namespace;
     * [sentItems] are those the wallet sends, none at all when the map is empty. [msoBytes] turns
     * the Mobile Security Object into the bytes signed, so that a test can write what a decoded
     * map cannot hold.
     */
    @Suppress("LongParameterList", "LongMethod") // test factory: every parameter is an independent, defaulted axis
    fun deviceResponse(
        binding: MdocRequestBinding,
        nonce: String,
        issuerAlgorithm: DataItem? = curveAlgorithm(issuerCurve),
        x5chain: X5chainPlace = X5chainPlace.UNPROTECTED,
        x5chainValue: DataItem = X509CertChain(listOf(issuerCertificate)).toDataItem(),
        deviceCurve: EcCurve = EcCurve.P256,
        deviceAlgorithm: DataItem? = curveAlgorithm(deviceCurve),
        deviceAuth: DeviceAuthKind = DeviceAuthKind.SIGNATURE,
        docType: String = binding.docType,
        msoDocType: String = docType,
        items: Map<String, List<ByteArray>> =
            issuerItems(mapOf(binding.docType to mapOf("age_over_18" to Simple.TRUE))),
        sentItems: Map<String, List<ByteArray>> = items,
        deviceElements: Map<String, Map<String, DataItem>> = emptyMap(),
        deviceNamespacesAuthorized: List<String> = deviceElements.keys.toList(),
        signedAt: Instant = SIGNED_AT,
        validFrom: Instant = signedAt,
        validUntil: Instant = VALID_UNTIL,
        msoVersion: String = "1.0",
        msoDeviceKey: Boolean = true,
        status: DataItem? = null,
        msoBytes: (CborMap) -> ByteArray = { Cbor.encode(it) },
        msoTag: Long = Tagged.ENCODED_CBOR,
        issuerProtectedHeaders: Map<CoseLabel, DataItem> = emptyMap(),
        issuerUnprotectedHeaders: Map<CoseLabel, DataItem> = emptyMap(),
        embedDevicePayload: Boolean = false,
    ): CborMap =
        runBlocking {
            val deviceKey = AsymmetricKey.anonymous(Crypto.createEcPrivateKey(deviceCurve))
            val mso =
                MobileSecurityObject(
                    version = msoVersion,
                    docType = msoDocType,
                    signedAt = signedAt,
                    validFrom = validFrom,
                    validUntil = validUntil,
                    expectedUpdate = null,
                    digestAlgorithm = Algorithm.SHA256,
                    valueDigests = valueDigests(items),
                    deviceKey = if (msoDeviceKey) deviceKey.publicKey else null,
                    deviceKeyAuthorizedNamespaces = deviceNamespacesAuthorized,
                ).toDataItem() as CborMap
            val signedMso = if (status == null) mso else mso.with("status", status)
            val x5chainHeader: Map<CoseLabel, DataItem> = mapOf(Cose.COSE_LABEL_X5CHAIN.toCoseLabel to x5chainValue)
            val inProtected = x5chain == X5chainPlace.PROTECTED || x5chain == X5chainPlace.BOTH
            val inUnprotected = x5chain == X5chainPlace.UNPROTECTED || x5chain == X5chainPlace.BOTH
            val issuerAuth =
                issuerAuth(
                    Cbor.encode(Tagged(msoTag, Bstr(msoBytes(signedMso)))),
                    issuerAlgorithm,
                    issuerProtectedHeaders + if (inProtected) x5chainHeader else emptyMap(),
                    issuerUnprotectedHeaders + if (inUnprotected) x5chainHeader else emptyMap(),
                )
            val issuerSigned =
                buildCborMap {
                    if (sentItems.isNotEmpty()) put("nameSpaces", nameSpaces(sentItems))
                    put("issuerAuth", issuerAuth)
                }
            val document =
                buildCborMap {
                    put("docType", docType)
                    put("issuerSigned", issuerSigned)
                    if (deviceAuth != DeviceAuthKind.NONE) {
                        val transcript = transcript(binding, nonce)
                        val signed =
                            deviceSigned(
                                transcript,
                                docType,
                                deviceElements,
                                deviceKey,
                                deviceAlgorithm,
                                deviceAuth,
                                embedDevicePayload,
                            )
                        put("deviceSigned", signed)
                    }
                }
            buildCborMap {
                put("version", "1.0")
                put("documents", buildCborArray { add(document) })
                put("status", 0)
            } as CborMap
        }

    private suspend fun valueDigests(items: Map<String, List<ByteArray>>): Map<String, Map<Long, ByteString>> =
        items.mapValues { (_, encoded) ->
            encoded.associate { item ->
                val tagged = Cbor.encode(Tagged(Tagged.ENCODED_CBOR, Bstr(item)))
                Cbor.decode(item)["digestID"].asNumber to ByteString(Crypto.digest(Algorithm.SHA256, tagged))
            }
        }

    private fun nameSpaces(items: Map<String, List<ByteArray>>): DataItem =
        buildCborMap {
            for ((namespace, encoded) in items) {
                val tagged = encoded.map<ByteArray, DataItem> { Tagged(Tagged.ENCODED_CBOR, Bstr(it)) }
                put(namespace, CborArray(tagged.toMutableList(), false))
            }
        }

    private fun transcript(
        binding: MdocRequestBinding,
        nonce: String,
    ): DataItem {
        val thumbprint = binding.responseEncryptionKeyThumbprint?.let { Base64.getUrlDecoder().decode(it) }
        return sessionTranscript(binding.clientId, nonce, thumbprint, binding.responseUri)
    }

    private suspend fun issuerAuth(
        payload: ByteArray,
        algorithm: DataItem?,
        protectedHeaders: Map<CoseLabel, DataItem>,
        unprotectedHeaders: Map<CoseLabel, DataItem>,
    ): DataItem =
        Cose
            .coseSign1Sign(
                signingKey = issuerKey,
                message = payload,
                includeMessageInPayload = true,
                protectedHeaders = algorithmHeader(algorithm) + protectedHeaders,
                unprotectedHeaders = unprotectedHeaders,
            ).withAlgorithmOnlyIfGiven(algorithm)
            .toDataItem()

    /** `deviceSigned`, signed over the `DeviceAuthentication` of this session, laid out as Multipaz lays it out. */
    @Suppress("LongParameterList") // test factory
    private suspend fun deviceSigned(
        transcript: DataItem,
        docType: String,
        elements: Map<String, Map<String, DataItem>>,
        deviceKey: AsymmetricKey,
        algorithm: DataItem?,
        kind: DeviceAuthKind,
        embedPayload: Boolean,
    ): DataItem {
        val namespaces =
            buildCborMap {
                for ((namespace, values) in elements) {
                    put(namespace, buildCborMap { for ((name, value) in values) put(name, value) })
                }
            }
        val deviceNamespaces = Tagged(Tagged.ENCODED_CBOR, Bstr(Cbor.encode(namespaces)))
        val deviceAuthentication =
            buildCborArray {
                add("DeviceAuthentication")
                add(transcript)
                add(docType)
                add(deviceNamespaces)
            }
        val signature =
            Cose
                .coseSign1Sign(deviceKey, taggedCbor(deviceAuthentication), embedPayload, algorithmHeader(algorithm))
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

/** A copy of this DeviceResponse with item [index] of the `issuerAuth` array replaced by [value]. */
internal fun CborMap.withIssuerAuthItem(
    index: Int,
    value: DataItem,
): CborMap =
    withDocument { document ->
        val issuerSigned = document.items.getValue(Tstr("issuerSigned")) as CborMap
        val issuerAuth = issuerSigned.items.getValue(Tstr("issuerAuth")) as CborArray
        val changed = CborArray(issuerAuth.items.toMutableList().also { it[index] = value }, false)
        document.with("issuerSigned", issuerSigned.with("issuerAuth", changed))
    }

/** A copy of this DeviceResponse with item [index] of the `deviceSignature` array replaced by [value]. */
internal fun CborMap.withDeviceSignatureItem(
    index: Int,
    value: DataItem,
): CborMap =
    withDocument { document ->
        val deviceSigned = document.items.getValue(Tstr("deviceSigned")) as CborMap
        val deviceAuth = deviceSigned.items.getValue(Tstr("deviceAuth")) as CborMap
        val signature = deviceAuth.items.getValue(Tstr("deviceSignature")) as CborArray
        val changed = CborArray(signature.items.toMutableList().also { it[index] = value }, false)
        document.with("deviceSigned", deviceSigned.with("deviceAuth", deviceAuth.with("deviceSignature", changed)))
    }
