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

import org.multipaz.cbor.Bstr
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.CborMap
import org.multipaz.cbor.DataItem
import org.multipaz.cbor.Tstr
import org.multipaz.cbor.toDataItem

/** A map encoded by hand from encoded values: the one way to send a key twice, since a decoded map keeps one. */
internal fun encodedMap(vararg pairs: Pair<DataItem, ByteArray>): ByteArray {
    check(pairs.size < 24) { "a one-byte map header holds fewer than 24 pairs" }
    return pairs.fold(byteArrayOf((0xa0 + pairs.size).toByte())) { bytes, (key, value) ->
        bytes + Cbor.encode(key) + value
    }
}

internal fun CborMap.encodedPairs(): Array<Pair<DataItem, ByteArray>> =
    items.entries.map { it.key to Cbor.encode(it.value) }.toTypedArray()

/** The `random` of the items a test writes: the same each time, so that an item can be written again. */
internal val ITEM_RANDOM = ByteArray(32) { it.toByte() }

/** An encoded `IssuerSignedItem` whose members are written by hand, after `digestID` and `random`. */
internal fun rawItem(
    digestId: Long,
    vararg members: Pair<String, ByteArray>,
    random: ByteArray = ITEM_RANDOM,
): ByteArray =
    encodedMap(
        Tstr("digestID") to Cbor.encode(digestId.toDataItem()),
        Tstr("random") to Cbor.encode(Bstr(random)),
        *members.map { (name, value) -> Tstr(name) to value }.toTypedArray(),
    )

/** An encoded `IssuerSignedItem`. */
internal fun issuerItem(
    digestId: Long,
    name: String,
    value: DataItem,
    random: ByteArray = ITEM_RANDOM,
): ByteArray =
    rawItem(
        digestId,
        "elementIdentifier" to Cbor.encode(Tstr(name)),
        "elementValue" to Cbor.encode(value),
        random = random,
    )

/** The items of [elements], namespace by namespace, with digest ids counted from 0 in each. */
internal fun issuerItems(elements: Map<String, Map<String, DataItem>>): Map<String, List<ByteArray>> =
    elements.mapValues { (_, values) ->
        values.entries.mapIndexed { index, (name, value) -> issuerItem(index.toLong(), name, value) }
    }
