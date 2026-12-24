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
 * about it, would put there something its sender wrote. The one `detail` that is not here is the
 * reason a `TrustEvaluator` gives for not trusting an issuer.
 */
internal object MdocPhrases {
    const val NOT_AN_MDOC = "not an mdoc presentation"
    const val NO_BINDING = "no mdoc request binding in the verification context"
    const val NO_REQUEST = "no requested claims in the verification context"
    const val NOT_AN_ELEMENT = "a requested claim does not name a namespace and an element"
    const val TOO_LONG = "presentation exceeds the size limit"
    const val NOT_BASE64URL = "the DeviceResponse is not base64url"
    const val NOT_CBOR = "the DeviceResponse is not CBOR"
    const val COMPOSITE_MAP_KEY = "the DeviceResponse has a map key that is an array, a map or a tag"
    const val NESTED_TOO_DEEPLY = "the DeviceResponse is nested too deeply"
    const val TOO_MANY_LABELS = "a COSE header or key of the DeviceResponse has too many labels"
    const val NOT_AS_ENCODED = "the DeviceResponse has a map key sent twice or an encoding that is not accepted"
    const val NOT_A_DEVICE_RESPONSE = "the DeviceResponse lacks version, status or documents"
    const val UNKNOWN_MEMBER = "the DeviceResponse has an unexpected member"
    const val UNSUPPORTED_VERSION = "only DeviceResponse version 1.0 is supported"
    const val ERROR_STATUS = "the DeviceResponse reports an error status"
    const val NO_DOCUMENT = "the DeviceResponse carries no document"
    const val NOT_ONE_PLAIN_DOCUMENT = "only a DeviceResponse with one plain document is supported"
    const val DOES_NOT_DECODE = "the DeviceResponse does not decode"
    const val SIGNATURE_NOT_AS_ENCODED = "a signature has an encoding that is not accepted"
    const val DEVICE_ELEMENTS_NOT_AS_ENCODED = "what the device signed has an encoding that is not accepted"
    const val MSO_NOT_AS_ENCODED = "the Mobile Security Object has an encoding that is not accepted"
    const val UNSUPPORTED_MSO_VERSION = "only Mobile Security Object version 1.0 is supported"
    const val NO_ISSUER_CHAIN = "the issuer signature carries no certificate chain"
    const val CHAIN_TOO_LONG = "the issuer's certificate chain has too many certificates"
    const val CHAIN_TWICE = "the issuer signature carries its certificate chain in both headers"
    const val ISSUER_CERTIFICATE_DOES_NOT_DECODE = "the issuer certificate does not decode"
    const val ISSUER_ALGORITHM = "issuer signature algorithm is not accepted"
    const val NO_DEVICE_SIGNATURE = "the document is not bound to a device key"
    const val DEVICE_MAC = "device authentication by MAC is not accepted"
    const val DEVICE_ALGORITHM = "device signature algorithm is not accepted"
    const val NO_ISSUER_KEYS = "no trusted issuer keys"
    const val OTHER_CERTIFICATE = "the certificate verified is not the one trust was asked for"
    const val OTHER_KEY = "the signer's key is not one of the trusted issuer's"
    const val ISSUER_SIGNATURE = "issuer signature does not verify"
    const val ISSUER_CERTIFICATE = "the issuer's certificate chain is not one its signature can rest on"
    const val SIGNED_OUTSIDE_CERTIFICATE = "the document is dated outside the validity of its signer's certificate"
    const val NOT_YET_VALID = "credential is not yet valid"
    const val EXPIRED = "credential is expired"
    const val DEVICE_SIGNATURE = "device signature does not verify for this request"
    const val TAMPERED = "an element does not match the digest the issuer signed"
    const val INVALID_MSO = "the Mobile Security Object is not valid"
    const val DOES_NOT_VERIFY = "the mdoc does not verify"
    const val TYPE_NOT_AUTHORISED = "issuer is not authorised for this credential type"
    const val OTHER_TYPE = "credential type is not the one requested"
    const val HAS_STATUS = "credential has a status, which is not checked for an mdoc"
    const val ELEMENT_NOT_AS_SIGNED = "a requested element has an encoding that is not accepted"
    const val ELEMENT_NOT_SUPPORTED = "a requested element has a value of a type that is not supported"
    const val NOT_WHAT_WAS_REQUESTED = "presentation does not disclose what was requested"
}
