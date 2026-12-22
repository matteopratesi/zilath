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

/**
 * Every `detail` this module writes into a rejection. Fixed phrases: a rejection's `detail`
 * reaches the log, and a phrase that quoted the presentation, or the text of an exception
 * about it, would put there something its sender wrote.
 */
internal object MdocPhrases {
    const val NOT_AN_MDOC = "not an mdoc presentation"
    const val NO_BINDING = "no mdoc request binding in the verification context"
    const val TOO_LONG = "presentation exceeds the size limit"
    const val NOT_BASE64URL = "the DeviceResponse is not base64url"
    const val NOT_CBOR = "the DeviceResponse is not CBOR"
    const val NOT_AS_ENCODED = "the DeviceResponse has a map key sent twice or an encoding that is not accepted"
    const val NOT_A_DEVICE_RESPONSE = "the DeviceResponse lacks version, status or documents"
    const val UNKNOWN_MEMBER = "the DeviceResponse has an unexpected member"
    const val UNSUPPORTED_VERSION = "only DeviceResponse version 1.0 is supported"
    const val ERROR_STATUS = "the DeviceResponse reports an error status"
    const val NO_DOCUMENT = "the DeviceResponse carries no document"
    const val NOT_ONE_PLAIN_DOCUMENT = "only a DeviceResponse with one plain document is supported"
    const val DOES_NOT_DECODE = "the DeviceResponse does not decode"
    const val NO_ISSUER_CHAIN = "the issuer signature carries no certificate chain"
    const val CHAIN_TWICE = "the issuer signature carries its certificate chain in both headers"
    const val ISSUER_CERTIFICATE_DOES_NOT_DECODE = "the issuer certificate does not decode"
    const val ISSUER_ALGORITHM = "issuer signature algorithm is not accepted"
    const val NO_DEVICE_SIGNATURE = "the document is not bound to a device key"
    const val DEVICE_MAC = "device authentication by MAC is not accepted"
    const val DEVICE_ALGORITHM = "device signature algorithm is not accepted"
    const val NOT_COMPLETE = "mdoc verification is not complete yet"
}
