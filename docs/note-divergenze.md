# IT-Wallet vs ARF/EUDI divergences

Observed against IT-Wallet v1.4.5 with PagoPA conformance tool 1.2.1; the target is now
v1.4.7 and the divergences below still hold, because neither the 1.4.5 → 1.4.6 delta nor the
1.4.6 → 1.4.7 one touches the RP flow requirements (see [spec-version.md](spec-version.md)). Tool details: 1.2.1
(`@pagopa/it-wallet-conformance-tool`, wallet version `V1_4`). The EUDI reference verifier
(`eudi-srv-verifier-endpoint`) has been cloned for comparison; a runtime side-by-side has
not been run yet.

## Specification-level divergences

| Topic | ARF / EUDI reference | IT-Wallet v1.4.5 |
|---|---|---|
| Trust model | X.509 chains / `verifier_attestation` | **OpenID Federation**: entity statements, trust chain to a national Trust Anchor, `trust_chain` JWS header for offline validation |
| Credential query | `presentation_definition` (legacy) still common | **`dcql_query` only** |
| Response mode | `direct_post` allowed | **`direct_post.jwt` mandatory**, response always JWE (ECDH-ES P-256, A128GCM/A256GCM) |
| Client identifier | various schemes | only `openid_federation:` and `x509_hash:` prefixes |
| RP metadata | verifier metadata via its own endpoints | `client_metadata` in the JAR must carry `jwks`, `encrypted_response_enc_values_supported`, `vp_formats_supported` (OpenID4VP 1.0 member names) |

## Conformance-tool behaviors stricter than (or beyond) the spec text

- The JAR header schema requires **`x5c` for every client id scheme** in V1_3/V1_4, while the
  spec marks it mandatory only for `x509_hash` (optional with `openid_federation`).
- The local Trust Anchor serves on `https://localhost:3001` but identifies itself as
  `https://trust-anchor.wct.example.org:3001`: chain validation must use the entity id from
  the anchor's own entity configuration, not the URL it is reached at.
- The mock PID (vct `urn:eudi:pid:it:1`) carries its **`trust_chain` in the JWS header**
  (offline scenario): a verifier must support provided-chain validation, not only online
  resolution. The library checks a provided chain's shape and anchor and then refreshes it
  online, since IT-Wallet 1.4.6 §6.9 and §6.12.1 want revocation verifiable online and a
  provided chain refreshed when a connection is available; `FederationTrustEvaluator`'s
  `offlineFallback` takes a document from the header only when the federation could not be
  reached and that document cannot be fetched. One limit comes from the JOSE library, not
  from the specifications: Nimbus JOSE+JWT refuses a header over 20,000 characters, and the
  production disability card issuer's entity configuration alone is 39,668. A credential
  embedding that chain is rejected (`MALFORMED`, "issuer JWT header exceeds the parser
  limit"); one without it is resolved online.
- The statement about the mock issuer, the second element of that `trust_chain`, is a
  subordinate statement that carries `authority_hints: []` (reported:
  pagopa/wallet-conformance-test#238, open on 2026-10-16). OpenID Federation 1.0 §3.1.2 and
  §3.2 reserve `authority_hints` to entity configurations: "If the `authority_hints` Claim
  is present, the Entity Statement MUST be an Entity Configuration". Since 0.4.0 the library
  refuses such a chain, so the PID of the tool's 1.2.1 release is rejected
  `UNTRUSTED_ISSUER`.
- Wallet **authorization error responses** are posted to the same `response_uri` and the RP
  must acknowledge them with HTTP 200 (`direct_post` semantics). Under `direct_post.jwt` an error
  is taken both in clear and inside the encrypted response.

## Age verification: the AltID guide and what the app does

Observed on 2026-12-18 with the app "AltID StableTest", build 1.3.0, against the guide "Technical
Integration: AltID", version 1.0.2.

- **`vp_token` is JSON on the wire.** The example in the guide's Appendix F has the DeviceResponse
  alone in the form parameter. The app posts `{"proof_of_age":["…"]}`, which is what OpenID4VP 1.0
  §8.1 and Annex A of the profile have. `AgeVerificationFlow` accepts the JSON alone.
- **The example of Appendix F does not verify.** Its device signature is not one over the request
  printed with it; the two probably come from different sessions. The tests hold the verifier to
  that: every check before the device signature passes, and that one fails.
- **The issuer's certificate is the trust anchor.** Table 13 lists the certificates that sign the
  attestations, not a CA above them. The test one is self-signed and says `CA:FALSE`; it carries
  the extended key usages of a TLS server and client, and none of a document signer. So the
  library cannot ask a signer for an extended key usage, and pinning the certificate is the way
  to trust AltID alone.
- **The attestations are dated at midnight.** The response the tests replay, received on
  2026-12-18, is signed, and valid, from 00:00 of that day, for 30 days. The guide (2.2.2) says
  an attestation expires after 30 days or on the holder's birthday, whichever comes first, with
  the issuance date always set 30 days before: so `signed` can lie days before the attestation
  was made. The verifier refuses a document whose `signed` date is outside the validity of its
  signer's certificate (`INVALID_ISSUER_SIGNATURE`, with a `detail` of its own), so one dated
  before a new certificate's `notBefore` would be refused. None has been observed. To ask AltID:
  how long after its `notBefore` a new certificate starts signing.
- **The request does not say which formats the verifier takes.** OpenID4VP 1.0 has a verifier send
  `vp_formats_supported` in `client_metadata` when the wallet cannot know it otherwise. The
  example request of Annex A sends no `client_metadata`, and neither does `AgeVerificationFlow`:
  the profile has one format, and AltID answered a request without it.

## Known gaps on our side

1. **Same-device flow**: implemented in the library — `FlowMode.SAME_DEVICE`
   transactions, wallet-response ack carrying `redirect_uri` with a single-use
   `response_code` (also on wallet cancellation, RPR-59), `consumeResponseCode` exchange
   for the return leg, callback base in `RpEndpoints`/starter properties, demo `/demo/cb`
   endpoint plus a same-device link on the event page. Confirmed by the 2026-08-27
   conformance re-run (67 passed, 23 failed, 1 skipped — see
   [docs/conformance/2026-08-27](conformance/2026-08-27/README.md)), up from 33 passed.
2. **RP federation onboarding**: the RP now publishes its entity configuration
   at `/.well-known/openid-federation` (`federation_entity` + `openid_credential_verifier`
   metadata, attested `request_uris`/`response_uris` (as bases, see 7), protocol JWKS by value) and the JAR
   carries the RP `trust_chain` header when the federation provides one. It also publishes
   the trust marks it was issued (`RpFederationConfig.trustMarks`, as `trust_marks`, OpenID
   Federation 1.0 §3.1.2), which IT-Wallet 1.4.6 onboarding asks of a relying party; each
   is checked when the configuration is built for the shape a wallet checks — typed
   `trust-mark+jwt`, with a `kid`, its `iss`, the configured `trust_mark_type`, the relying
   party as `sub`, `iat`, and the `exp` IT-Wallet requires — but its signature is not,
   since the relying party does not hold its issuer's key. An expired mark is no longer
   published, and a `TrustMarkSource` renews marks without a restart. What remains is the onboarding itself
   — registration under a superior and the fetch endpoints a real federation requires —
   which needs a counterpart (IPZS test environment or the AgID registration procedure,
   still unpublished). `policy_uri` and `logo_uri`, which IT-Wallet 1.4.7 requires in a leaf's
   `federation_entity`, are published only when configured (`RpFederationConfig.policyUri` and
   `logoUri`), so that a relying party without them still starts.
3. **`metadata_policy` operators**: applied — `value`, `add`, `default`,
   `one_of`, `subset_of`, `superset_of`, `essential` are merged anchor-first and resolved
   against the leaf metadata; the credential keys come from the resolved metadata.
4. **KB-JWT audience**: the two specifications disagree on whether the audience
   carries the Client Identifier Prefix. OpenID4VP 1.0 (App. B.3.6) says it is the Client
   Identifier and its example keeps the prefix; the IT-Wallet rules (1.4.7, remote flow) say
   it must match the "Relying Party unique entity identifier", which reads as the stripped
   form. The conformance tool used to follow both, OpenID4VP in its wallet and the profile
   wording in RPR-105/106 (reported: pagopa/wallet-conformance-test#221). Its maintainers
   have settled the tool on the OpenID4VP reading: since commit `770ba78` RPR-105/106 compare
   the audience with the full `client_id`, prefix included, and #221 was closed on
   2026-10-08. As of that date the change is in the tool's `v1.2.2` tag but in no release on
   npm, where the latest is 1.2.1. The profile's text has not changed, and a wallet may still
   follow it, so the verifier keeps accepting BOTH forms of its own identifier (never a
   third party's).
5. Status list tokens are validated per draft §8.3 — signature, `typ`, `sub`, expiry, with a
   minute of tolerance — but
   only when signed by the **issuer of the credential being checked**. The draft permits a
   separate Status Issuer (§11.3) and mandates no way to establish trust in one, so a token
   from any other entity is `UNKNOWN`. Supporting a third-party status issuer needs a policy
   decision and configuration; it is not a default. And Token Status List is the only
   status **mechanism** evaluated: a credential whose `status` carries `status_assertion` or
   `status_attestation` and no `status_list` is rejected (`STATUS_CHECK_FAILED`, "status
   mechanism not supported"). The production disability card issuer
   (`https://eaa.wallet.ipzs.it/1-0`), in its entity configuration as served on
   2026-09-24, advertises a status assertion and a status attestation endpoint and no
   status list.
6. The issuer JWT's and key-binding JWT's `typ` headers are checked only when PRESENT. The
   specification requires them, but our own vectors omit them and there is no evidence yet
   about the production IT-Wallet issuer — and rejecting a genuine credential is, on this
   project, as costly as accepting a forged one. Revisit with a real credential in hand.
7. **Attested URIs are bases.** The entity configuration lists `request_uris`,
   `response_uris` and `redirect_uris` as the configured bases, while the URIs sent append the
   transaction id (`<base>/<id>`, and `?response_code=` on the redirect). IT-Wallet 1.4.6
   (WP_094a) has a same-device `redirect_uri` be one the trust chain attests; whether a wallet
   compares these lists exactly or by prefix has not been observed. One that compares exactly
   would refuse a relying party with an `openid_federation:` client id.
8. **Historical keys are not read.** A credential, or a status list token, verifies only with a
   key in the issuer's current resolved `openid_credential_issuer.jwks`. Once an issuer drops
   a key from it, every card signed under that key is refused.
9. **Two shapes RFC 9901 allows are refused as `DISCLOSURE_TAMPERED`**, because of
   `eudi-lib-jvm-sdjwt-kt` 0.13.1: two disclosed array elements with the same primitive value,
   when the value's text is itself canonical unpadded base64url (`"UA"`, `true` or `100`, not
   `"IT"`); and a disclosed element of an array that sits directly inside a plaintext array. No
   IT-Wallet credential is known to have either shape. That library accepts both since 0.14.0,
   but from that version it also puts the claims back together while it verifies, before the
   checks Zilath makes on them, and from 0.19.0 it judges dates and key binding by itself, with
   its own clock. Moving to it means redoing that part of the verifier.
