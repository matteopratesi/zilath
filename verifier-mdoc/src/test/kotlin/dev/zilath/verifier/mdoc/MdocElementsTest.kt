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

import dev.zilath.verifier.core.ClaimPathSegment
import dev.zilath.verifier.core.RejectionReason
import dev.zilath.verifier.core.RequestedClaim
import dev.zilath.verifier.core.RequestedClaims
import dev.zilath.verifier.core.VerificationResult
import dev.zilath.verifier.mdoc.MdocFixtures.AGE
import dev.zilath.verifier.mdoc.MdocFixtures.BINDING
import dev.zilath.verifier.mdoc.MdocFixtures.DOC_TYPE
import dev.zilath.verifier.mdoc.MdocFixtures.NONCE
import dev.zilath.verifier.mdoc.MdocFixtures.assertRejected
import dev.zilath.verifier.mdoc.MdocFixtures.assertVerified
import dev.zilath.verifier.mdoc.MdocFixtures.claim
import dev.zilath.verifier.mdoc.MdocFixtures.context
import dev.zilath.verifier.mdoc.MdocFixtures.requested
import dev.zilath.verifier.mdoc.MdocFixtures.trusting
import dev.zilath.verifier.mdoc.MdocFixtures.verify
import kotlinx.serialization.json.JsonPrimitive
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test
import org.multipaz.cbor.Bstr
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.CborArray
import org.multipaz.cbor.CborDouble
import org.multipaz.cbor.CborMap
import org.multipaz.cbor.DataItem
import org.multipaz.cbor.IndefLengthBstr
import org.multipaz.cbor.IndefLengthTstr
import org.multipaz.cbor.Nint
import org.multipaz.cbor.Simple
import org.multipaz.cbor.Tagged
import org.multipaz.cbor.Tstr
import org.multipaz.cbor.Uint
import org.multipaz.cbor.buildCborMap
import org.multipaz.cbor.toDataItem

/** What the document carries: its elements, its Mobile Security Object, and what is handed over of them. */
class MdocElementsTest {
    private val wallet = TestWallet()
    private val response = wallet.deviceResponse(BINDING, NONCE)

    private fun result(
        presented: CborMap,
        requested: RequestedClaims = requested(AGE),
    ): VerificationResult = verify(presented, context(trusting(wallet), requested))

    private fun presenting(items: Map<String, List<ByteArray>>) = wallet.deviceResponse(BINDING, NONCE, items = items)

    private fun withValue(value: DataItem) = presenting(issuerItems(mapOf(DOC_TYPE to mapOf(AGE to value))))

    private fun assertRefused(
        reason: RejectionReason,
        detail: String,
        flawed: CborMap,
    ) {
        assertVerified(result(response))
        assertRejected(result(flawed), reason, detail)
    }

    @Test
    fun `a value the wallet changed does not match what the issuer signed`() {
        val signed = issuerItems(mapOf(DOC_TYPE to mapOf(AGE to Simple.FALSE)))
        val sent = issuerItems(mapOf(DOC_TYPE to mapOf(AGE to Simple.TRUE)))
        val changed = wallet.deviceResponse(BINDING, NONCE, items = signed, sentItems = sent)
        assertRefused(RejectionReason.DISCLOSURE_TAMPERED, MdocPhrases.TAMPERED, changed)
    }

    private fun rawElement(vararg members: Pair<String, ByteArray>) =
        presenting(mapOf(DOC_TYPE to listOf(rawItem(0, *members))))

    private val identifier = "elementIdentifier" to Cbor.encode(Tstr(AGE))

    private fun value(item: DataItem) = "elementValue" to Cbor.encode(item)

    @Test
    fun `an element the issuer signed with two readings is refused`() {
        assertVerified(result(rawElement(identifier, value(Simple.TRUE))))
        val valueTwice = rawElement(identifier, value(Simple.FALSE), value(Simple.TRUE))
        assertRefused(RejectionReason.MALFORMED, MdocPhrases.ELEMENT_NOT_AS_SIGNED, valueTwice)
        val other = "elementIdentifier" to Cbor.encode(Tstr("age_over_16"))
        val identifierTwice = rawElement(other, identifier, value(Simple.TRUE))
        assertRefused(RejectionReason.MALFORMED, MdocPhrases.ELEMENT_NOT_AS_SIGNED, identifierTwice)
    }

    @Test
    fun `an element signed with no value is refused`() {
        assertRefused(RejectionReason.MALFORMED, MdocPhrases.DOES_NOT_VERIFY, rawElement(identifier))
    }

    @Test
    fun `a text value that is not UTF-8 is refused`() {
        // A text string of one byte: "a", then 0xff, which no UTF-8 text holds.
        val sound = rawElement(identifier, "elementValue" to byteArrayOf(0x61, 0x61))
        assertVerified(result(sound), """{"$DOC_TYPE":{"$AGE":"a"}}""")
        val broken = rawElement(identifier, "elementValue" to byteArrayOf(0x61, 0xff.toByte()))
        assertRefused(RejectionReason.MALFORMED, MdocPhrases.ELEMENT_NOT_AS_SIGNED, broken)
    }

    private fun withMso(write: (CborMap) -> ByteArray) = wallet.deviceResponse(BINDING, NONCE, msoBytes = write)

    @Test
    fun `a Mobile Security Object with two readings is refused`() {
        assertVerified(result(withMso { encodedMap(*it.encodedPairs()) }))
        val validityTwice =
            withMso { mso ->
                val validity = mso.items.getValue(Tstr("validityInfo"))
                encodedMap(*mso.encodedPairs(), Tstr("validityInfo") to Cbor.encode(validity))
            }
        assertRefused(RejectionReason.MALFORMED, MdocPhrases.MSO_NOT_AS_ENCODED, validityTwice)
        val hiddenStatus =
            withMso { mso ->
                encodedMap(*mso.encodedPairs(), IndefLengthTstr(listOf("status")) to Cbor.encode(statusList()))
            }
        assertRefused(RejectionReason.MALFORMED, MdocPhrases.MSO_NOT_AS_ENCODED, hiddenStatus)
    }

    /** The Mobile Security Object with a member more, under [key], in its `validityInfo`. */
    private fun withValidityMember(key: DataItem) =
        withMso { mso ->
            val validity = mso.items.getValue(Tstr("validityInfo")) as CborMap
            val written = encodedMap(*validity.encodedPairs(), key to Cbor.encode(Tstr("2020-01-01T00:00:00Z")))
            val pairs = mso.encodedPairs().map { if (it.first == Tstr("validityInfo")) it.first to written else it }
            encodedMap(*pairs.toTypedArray())
        }

    @Test
    fun `a key of indefinite length inside the Mobile Security Object is refused, a plain one is not`() {
        assertVerified(result(withValidityMember(Tstr("another"))))
        val twins =
            listOf(
                IndefLengthTstr(listOf("validFrom")),
                IndefLengthTstr(listOf("another")),
                IndefLengthBstr(listOf(byteArrayOf(1))),
            )
        for (key in twins) {
            assertRefused(RejectionReason.MALFORMED, MdocPhrases.MSO_NOT_AS_ENCODED, withValidityMember(key))
        }
    }

    @Test
    fun `a requested element with a key of indefinite length is refused`() {
        val twin =
            encodedMap(
                Tstr("digestID") to Cbor.encode(0.toDataItem()),
                Tstr("random") to Cbor.encode(Bstr(ITEM_RANDOM)),
                Tstr("elementIdentifier") to Cbor.encode(Tstr(AGE)),
                Tstr("elementValue") to Cbor.encode(Simple.TRUE),
                IndefLengthTstr(listOf("elementValue")) to Cbor.encode(Simple.FALSE),
            )
        assertRefused(
            RejectionReason.MALFORMED,
            MdocPhrases.ELEMENT_NOT_AS_SIGNED,
            presenting(mapOf(DOC_TYPE to listOf(twin))),
        )
    }

    @Test
    fun `a Mobile Security Object under another tag than embedded CBOR is refused`() {
        val flawed = wallet.deviceResponse(BINDING, NONCE, msoTag = 99L)
        assertRefused(RejectionReason.MALFORMED, MdocPhrases.DOES_NOT_DECODE, flawed)
    }

    @Test
    fun `only Mobile Security Object version 1_0 is supported`() {
        for (version in listOf("2.0", "1.1")) {
            assertRefused(
                RejectionReason.UNSUPPORTED_FORMAT,
                MdocPhrases.UNSUPPORTED_MSO_VERSION,
                wallet.deviceResponse(BINDING, NONCE, msoVersion = version),
            )
        }
    }

    private fun statusList(): DataItem =
        buildCborMap {
            put(
                "status_list",
                buildCborMap {
                    put("idx", 1)
                    put("uri", "https://issuer.example/status/1")
                },
            )
        }

    @Test
    fun `a document with a status of any form is refused`() {
        for (status in listOf(statusList(), Tstr("not a status"), Simple.NULL)) {
            assertRefused(
                RejectionReason.STATUS_CHECK_FAILED,
                MdocPhrases.HAS_STATUS,
                wallet.deviceResponse(BINDING, NONCE, status = status),
            )
        }
    }

    @Test
    fun `nothing that was not requested is handed over, whoever signed it`() {
        val items =
            issuerItems(mapOf(DOC_TYPE to mapOf(AGE to Simple.TRUE, "portrait" to Bstr(byteArrayOf(1, 2, 3)))))
        val presented =
            wallet.deviceResponse(
                BINDING,
                NONCE,
                items = items,
                deviceElements = mapOf("device.namespace" to mapOf("said_by_the_device" to Simple.TRUE)),
            )
        assertVerified(result(presented))
    }

    @Test
    fun `an element the device signed does not answer a request for it`() {
        val namespace = "device.namespace"
        val presented =
            wallet.deviceResponse(BINDING, NONCE, deviceElements = mapOf(namespace to mapOf(AGE to Simple.TRUE)))
        assertVerified(result(presented))
        assertRejected(
            result(presented, RequestedClaims(listOf(claim(namespace, AGE)))),
            RejectionReason.QUERY_NOT_SATISFIED,
            MdocPhrases.NOT_WHAT_WAS_REQUESTED,
        )
    }

    @Test
    fun `an element the device may not sign, or the issuer signed too, is refused with the whole document`() {
        val byDevice = mapOf("device.namespace" to mapOf("said_by_the_device" to Simple.TRUE))
        assertVerified(result(wallet.deviceResponse(BINDING, NONCE, deviceElements = byDevice)))
        val unauthorized =
            wallet.deviceResponse(BINDING, NONCE, deviceElements = byDevice, deviceNamespacesAuthorized = emptyList())
        assertRefused(RejectionReason.MALFORMED, MdocPhrases.DOES_NOT_VERIFY, unauthorized)
        val signedTwice =
            wallet.deviceResponse(BINDING, NONCE, deviceElements = mapOf(DOC_TYPE to mapOf(AGE to Simple.FALSE)))
        assertRefused(RejectionReason.MALFORMED, MdocPhrases.DOES_NOT_VERIFY, signedTwice)
    }

    private fun assertHandedOver(
        value: DataItem,
        json: String,
    ) = assertVerified(result(withValue(value)), """{"$DOC_TYPE":{"$AGE":$json}}""")

    @Test
    fun `integers that fit a Long are handed over, and no others`() {
        assertHandedOver(Uint(Long.MAX_VALUE.toULong()), "${Long.MAX_VALUE}")
        assertHandedOver(Nint(1UL), "-1")
        assertHandedOver(Nint(1UL shl 63), "${Long.MIN_VALUE}")
        // Multipaz writes -2^64, whose absolute value does not fit, as 0.
        assertThat(Cbor.encode(Nint(0UL))).isEqualTo(byteArrayOf(0x3b) + ByteArray(8) { 0xff.toByte() })
        for (value in listOf(Uint(1UL shl 63), Nint((1UL shl 63) + 1UL), Nint(0UL))) {
            assertNotSupported(value)
        }
    }

    @Test
    fun `text and dates are handed over as the text written`() {
        assertHandedOver(Tstr("Utopia"), "\"Utopia\"")
        assertHandedOver(Tagged(Tagged.FULL_DATE_STRING, Tstr("2008-01-31")), "\"2008-01-31\"")
        assertHandedOver(Tagged(Tagged.DATE_TIME_STRING, Tstr("2008-01-31T10:00:00Z")), "\"2008-01-31T10:00:00Z\"")
    }

    private fun assertNotSupported(value: DataItem) =
        assertRefused(RejectionReason.UNSUPPORTED_FORMAT, MdocPhrases.ELEMENT_NOT_SUPPORTED, withValue(value))

    @Test
    fun `a requested value of any other type is refused`() {
        val others =
            listOf(
                Tagged(Tagged.FULL_DATE_STRING, Tstr("2008-13-40")),
                Tagged(Tagged.DATE_TIME_STRING, Tstr("yesterday")),
                Tagged(Tagged.DATE_TIME_STRING, 1.toDataItem()),
                Tagged(32L, Tstr("https://example.org")),
                Bstr(byteArrayOf(1)),
                Simple.NULL,
                CborArray(mutableListOf(Simple.TRUE), false),
                buildCborMap { put("over", 18) },
                CborDouble(18.0),
            )
        for (value in others) assertNotSupported(value)
    }

    private fun assertNotAnswered(
        presented: CborMap,
        requested: RequestedClaims = requested(AGE),
    ) = assertRejected(
        result(presented, requested),
        RejectionReason.QUERY_NOT_SATISFIED,
        MdocPhrases.NOT_WHAT_WAS_REQUESTED,
    )

    @Test
    fun `a requested element that is not there leaves the request unanswered`() {
        assertVerified(result(response))
        assertNotAnswered(presenting(issuerItems(mapOf(DOC_TYPE to mapOf("age_over_16" to Simple.TRUE)))))
        assertNotAnswered(wallet.deviceResponse(BINDING, NONCE, sentItems = emptyMap()))
    }

    @Test
    fun `a value outside the ones requested leaves the request unanswered`() {
        val path = listOf(ClaimPathSegment.Key(DOC_TYPE), ClaimPathSegment.Key(AGE))
        val onlyTrue = RequestedClaims(listOf(RequestedClaim(path, values = listOf(JsonPrimitive(true)))))
        assertVerified(result(response, onlyTrue))
        assertNotAnswered(withValue(Simple.FALSE), onlyTrue)
    }

    @Test
    fun `of two claim sets both satisfied only the first is handed over`() {
        val both =
            presenting(issuerItems(mapOf(DOC_TYPE to mapOf(AGE to Simple.TRUE, "age_over_16" to Simple.TRUE))))
        val claims =
            listOf(claim(DOC_TYPE, AGE).copy(id = "a"), claim(DOC_TYPE, "age_over_16").copy(id = "b"))
        val request = RequestedClaims(claims, claimSets = listOf(listOf("b"), listOf("a")))
        assertVerified(result(both, request), """{"$DOC_TYPE":{"age_over_16":true}}""")
    }

    @Test
    fun `two requested namespaces are handed over, each under its name`() {
        val items = issuerItems(mapOf(DOC_TYPE to mapOf(AGE to Simple.TRUE), "other.ns" to mapOf(AGE to Simple.FALSE)))
        val request = RequestedClaims(listOf(claim(DOC_TYPE, AGE), claim("other.ns", AGE)))
        assertVerified(result(presenting(items), request), """{"$DOC_TYPE":{"$AGE":true},"other.ns":{"$AGE":false}}""")
    }
}
