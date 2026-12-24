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

import dev.zilath.verifier.core.RejectionReason
import dev.zilath.verifier.core.TrustDecision
import dev.zilath.verifier.mdoc.MdocFixtures.BINDING
import dev.zilath.verifier.mdoc.MdocFixtures.DOC_TYPE
import dev.zilath.verifier.mdoc.MdocFixtures.NONCE
import dev.zilath.verifier.mdoc.MdocFixtures.assertRejected
import dev.zilath.verifier.mdoc.MdocFixtures.assertVerified
import dev.zilath.verifier.mdoc.MdocFixtures.context
import dev.zilath.verifier.mdoc.MdocFixtures.trusting
import dev.zilath.verifier.mdoc.MdocFixtures.verify
import org.assertj.core.api.Assertions.assertThat
import org.assertj.core.api.Assertions.assertThatThrownBy
import org.junit.jupiter.api.Test
import org.multipaz.cbor.Bstr
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.CborArray
import org.multipaz.cbor.CborMap
import org.multipaz.cbor.DataItem
import org.multipaz.cbor.Simple
import org.multipaz.cbor.Tagged
import org.multipaz.cbor.Tstr
import org.multipaz.cbor.toDataItem
import org.multipaz.cose.CoseLabel
import org.multipaz.cose.CoseNumberLabel
import kotlin.random.Random

/** What is refused of the shape of the CBOR before any of it is decoded. */
class CborShapeTest {
    private val wallet = TestWallet()
    private val response = wallet.deviceResponse(BINDING, NONCE)

    private val emptyArray = CborArray(mutableListOf(), false)
    private val compositeKeys: List<DataItem> =
        listOf(emptyArray, CborMap(mutableMapOf(), false), Tagged(1L, 1.toDataItem()))

    private fun mapWithKey(key: DataItem) = CborMap(mutableMapOf(key to 1.toDataItem()), false)

    /** A response whose elements are [value] beside the one asked for. */
    private fun withElement(value: DataItem): CborMap =
        wallet.deviceResponse(
            BINDING,
            NONCE,
            items = issuerItems(mapOf(DOC_TYPE to mapOf("age_over_18" to Simple.TRUE, "extra" to value))),
        )

    /** [levels] arrays, one inside another. */
    private fun arrays(levels: Int): DataItem =
        (1 until levels).fold(emptyArray as DataItem) { inner, _ -> CborArray(mutableListOf(inner), false) }

    private fun assertRefusedBeforeTrust(
        flawed: CborMap,
        detail: String,
    ) {
        val trust = MdocFixtures.RecordingTrust()
        assertRejected(verify(flawed, context(trust)), RejectionReason.MALFORMED, detail)
        assertThat(trust.inputs).isEmpty()
    }

    @Test
    fun `a key that is an array, a map or a tag is refused wherever the engine would decode it`() {
        assertVerified(verify(response, context(trusting(wallet))))
        for (key in compositeKeys) {
            val flawed =
                listOf(
                    response.with("extra", mapWithKey(key)),
                    // Under tag 24: an element of the issuer.
                    withElement(mapWithKey(key)),
                    // The protected headers, byte strings by their place in a COSE structure.
                    response.withIssuerAuthItem(PROTECTED, Bstr(Cbor.encode(mapWithKey(key)))),
                    response.withDeviceSignatureItem(PROTECTED, Bstr(Cbor.encode(mapWithKey(key)))),
                    // The payload, where the Mobile Security Object is under tag 24 in turn.
                    response.withIssuerAuthItem(PAYLOAD, Bstr(Cbor.encode(mapWithKey(key)))),
                    wallet.deviceResponse(BINDING, NONCE, msoBytes = { Cbor.encode(it.with("x", mapWithKey(key))) }),
                )
            flawed.forEach { assertRefusedBeforeTrust(it, MdocPhrases.COMPOSITE_MAP_KEY) }
        }
    }

    @Test
    fun `nesting is counted through the embedded CBOR, up to the limit and not past it`() {
        // Eight levels lead to an element: the response, documents, the document, issuerSigned,
        // nameSpaces, the namespace, tag 24 and the item.
        val deepest = MAX_CBOR_NESTING - ELEMENT_LEVELS
        assertVerified(verify(withElement(arrays(deepest)), context(trusting(wallet))))
        assertRefusedBeforeTrust(withElement(arrays(deepest + 1)), MdocPhrases.NESTED_TOO_DEEPLY)
    }

    private fun shapeOf(vararg bytes: Int) = checkCborShape(bytes.map { it.toByte() }.toByteArray())

    @Test
    fun `indefinite lengths are walked, not refused`() {
        shapeOf(0x9f, 0xff) // [_ ]
        shapeOf(0xbf, 0x61, 0x61, 0x9f, 0x01, 0xff, 0xff) // {_ "a": [_ 1]}
        shapeOf(0x5f, 0x41, 0x80, 0xff) // (_ h'80')
        shapeOf(0x7f, 0x61, 0x61, 0xff) // (_ "a")
        for (composite in listOf(
            intArrayOf(0xbf, 0x80, 0x01, 0xff), // {_ []: 1}
            intArrayOf(0x9f, 0xa1, 0x80, 0x01, 0xff), // [_ {[]: 1}]
            intArrayOf(0x5f, 0xa1, 0x80, 0x01, 0xff), // where a chunk should be, a decoder reads any item
        )) {
            assertThatThrownBy { shapeOf(*composite) }.isInstanceOf(MdocRejection::class.java)
        }
    }

    @Test
    fun `what is not CBOR is left to the decoder`() {
        val broken =
            listOf(
                intArrayOf(),
                intArrayOf(0x1c), // reserved additional information
                intArrayOf(0x1f), // an integer of indefinite length
                intArrayOf(0xff), // a break on its own
                intArrayOf(0xdf), // a tag of indefinite length
                intArrayOf(0x19, 0x01), // an argument cut short
                intArrayOf(0x42, 0x01), // a string longer than what is left
                intArrayOf(0x9b, 0x80, 0, 0, 0, 0, 0, 0, 0), // an array of 2^63 items
                intArrayOf(0x9f, 0x01), // no break
                intArrayOf(0xbf, 0x01), // a key and nothing else
                intArrayOf(0xa1), // a map and nothing else
            )
        broken.forEach { shapeOf(*it) }
    }

    @Test
    fun `truncated and random bytes raise nothing but a rejection`() {
        val random = Random(SEED)
        val genuine = Cbor.encode(response)
        val inputs =
            genuine.indices.map { genuine.copyOf(it) } +
                List(ROUNDS) { random.nextBytes(random.nextInt(genuine.size)) } +
                List(ROUNDS) {
                    genuine.copyOf().also { bytes ->
                        repeat(1 + random.nextInt(4)) { bytes[random.nextInt(bytes.size)] = random.nextBytes(1)[0] }
                    }
                }
        for (input in inputs) {
            try {
                checkCborShape(input)
            } catch (ignored: MdocRejection) {
                // The one thing it may throw.
            }
        }
    }

    /** [count] labels beside those the wallet writes itself, each an integer no header defines. */
    private fun labels(count: Int): Map<CoseLabel, DataItem> =
        (1..count).associate { CoseNumberLabel(LABEL_BASE + it) to 0.toDataItem() }

    private fun headerOf(labels: Int) =
        CborMap(
            (1..labels)
                .associate {
                    it.toDataItem() to 0.toDataItem()
                }.toMutableMap(),
            false,
        )

    @Test
    fun `a COSE header may have 32 labels and no more, protected or unprotected`() {
        // The wallet writes one of each: the algorithm, signed, and the certificate chain, not.
        val most = labels(MAX_COSE_LABELS - 1)
        val accepted =
            wallet.deviceResponse(BINDING, NONCE, issuerProtectedHeaders = most, issuerUnprotectedHeaders = most)
        assertVerified(verify(accepted, context(trusting(wallet))))
        val oneMore = labels(MAX_COSE_LABELS)
        val tooMany = Bstr(Cbor.encode(headerOf(MAX_COSE_LABELS + 1)))
        val flawed =
            listOf(
                wallet.deviceResponse(BINDING, NONCE, issuerProtectedHeaders = oneMore),
                wallet.deviceResponse(BINDING, NONCE, issuerUnprotectedHeaders = oneMore),
                response.withDeviceSignatureItem(PROTECTED, tooMany),
                response.withDeviceSignatureItem(UNPROTECTED, headerOf(MAX_COSE_LABELS + 1)),
            )
        flawed.forEach { assertRefusedBeforeTrust(it, MdocPhrases.TOO_MANY_LABELS) }
    }

    /** A response whose device key has as many labels as [labels] says, its own among them. */
    private fun withDeviceKeyOf(
        labels: Int,
        msoTag: Long = Tagged.ENCODED_CBOR,
    ): CborMap =
        wallet.deviceResponse(BINDING, NONCE, msoTag = msoTag, msoBytes = { mso ->
            val keyInfo = mso.items.getValue(Tstr("deviceKeyInfo")) as CborMap
            val key = LinkedHashMap((keyInfo.items.getValue(Tstr("deviceKey")) as CborMap).items)
            (1..labels - key.size).forEach { key[(LABEL_BASE + it).toDataItem()] = 0.toDataItem() }
            Cbor.encode(mso.with("deviceKeyInfo", keyInfo.with("deviceKey", CborMap(key, false))))
        })

    @Test
    fun `the device key may have 32 labels and no more`() {
        assertVerified(verify(withDeviceKeyOf(MAX_COSE_LABELS), context(trusting(wallet))))
        assertRefusedBeforeTrust(withDeviceKeyOf(MAX_COSE_LABELS + 1), MdocPhrases.TOO_MANY_LABELS)
    }

    @Test
    fun `what the issuer signed is looked at under any tag`() {
        // The engine opens it before it looks at the tag, which is refused only later.
        fun withMso(change: (CborMap) -> CborMap) =
            wallet.deviceResponse(BINDING, NONCE, msoTag = OTHER_TAG, msoBytes = { Cbor.encode(change(it)) })
        compositeKeys.forEach { key ->
            assertRefusedBeforeTrust(withMso { it.with("x", mapWithKey(key)) }, MdocPhrases.COMPOSITE_MAP_KEY)
        }
        assertRefusedBeforeTrust(withMso { it.with("x", arrays(MAX_CBOR_NESTING)) }, MdocPhrases.NESTED_TOO_DEEPLY)
        assertRefusedBeforeTrust(withDeviceKeyOf(MAX_COSE_LABELS + 1, OTHER_TAG), MdocPhrases.TOO_MANY_LABELS)
    }

    @Test
    fun `an element with a member named as a COSE structure or key is not taken for one`() {
        val large = headerOf(MAX_COSE_LABELS + 1)
        val sign1 = CborArray(mutableListOf(Bstr(Cbor.encode(large)), large, Simple.NULL, Bstr(ByteArray(0))), false)
        val named = mapOf("issuerAuth" to sign1, "deviceSignature" to sign1, "deviceMac" to sign1, "deviceKey" to large)
        val nothing = CborMap(mutableMapOf(), false)
        val element = named.entries.fold(nothing) { map, (name, value) -> map.with(name, value) }
        assertVerified(verify(withElement(element), context(trusting(wallet))))
        // Nor with the members that lead to them in the document.
        val nested =
            nothing
                .with("issuerSigned", element)
                .with("deviceSigned", nothing.with("deviceAuth", element))
                .with("deviceKeyInfo", element)
        assertVerified(verify(withElement(nested), context(trusting(wallet))))
    }

    @Test
    fun `a map that is not a COSE header is not bounded`() {
        val elements = (1..200).associate { "element_$it" to Simple.TRUE as DataItem } + ("age_over_18" to Simple.TRUE)
        val many = wallet.deviceResponse(BINDING, NONCE, items = issuerItems(mapOf(DOC_TYPE to elements)))
        assertVerified(verify(many, context(trusting(wallet))))
    }

    @Test
    fun `eight certificates are read and a ninth is refused before trust is asked`() {
        fun chainOf(size: Int) =
            wallet.deviceResponse(
                BINDING,
                NONCE,
                x5chainValue =
                    CborArray(
                        MutableList(size) { Bstr(wallet.issuerCertificate.encoded.toByteArray()) },
                        false,
                    ),
            )
        val trust = MdocFixtures.RecordingTrust(TrustDecision.Untrusted("asked"))
        assertRejected(verify(chainOf(8), context(trust)), RejectionReason.UNTRUSTED_ISSUER, "asked")
        assertThat(trust.inputs.single().certificateChain).hasSize(8)
        assertRefusedBeforeTrust(chainOf(9), MdocPhrases.CHAIN_TOO_LONG)
    }

    private companion object {
        const val PROTECTED = 0
        const val UNPROTECTED = 1
        const val LABEL_BASE = 1000L
        const val OTHER_TAG = 99L
        const val PAYLOAD = 2
        const val ELEMENT_LEVELS = 8
        const val SEED = 20261223
        const val ROUNDS = 2000
    }
}
