# Privacy by design

What this library does with the data it touches, what it keeps, and — the part most such
documents leave out — what it cannot promise. Written for the person who has to decide
whether to put Zilath in front of real users, and for the DPO who will ask them about it.

Every claim here is checkable against the source. File references are given so you do not
have to take any of it on trust; that is the whole point of shipping under AGPL-3.0.

## 1. Where this library sits

Zilath is **software, not a service**. There is no Zilath server, no account, no API key,
no telemetry, and no network call to anything the project controls. You compile it into
your application and it runs entirely inside your infrastructure.

In GDPR terms that means the authors of this library are neither controller nor processor
for your verifications: no personal data ever reaches them. **You** — the venue, the
ticketing platform, whoever deploys it — are the controller. This document does not make
your compliance decisions; it tells you precisely what the component under your control
does, so that you can make them.

## 2. What flows through a verification

A single verification of an SD-JWT VC, end to end. An age verification differs: its request
travels unsigned in the link, what comes back is an mdoc, and no revocation status is checked.

| Step | What is handled | Where it goes |
|---|---|---|
| Request | A DCQL query naming the credential type and the claim paths you ask for | Signed into the request object (JAR) the wallet fetches |
| Response | The wallet's response, carrying the SD-JWT VC presentation and its key-binding JWT. **Encrypted only on profiles that require it** — see below | Decrypted or parsed in memory; never written |
| Verification | Issuer signature, trust chain, key binding (`nonce`, `aud`, `sd_hash`), disclosure digests, validity window, the claims the request asked for, revocation status | Nothing written anywhere |
| Fetches | With `FederationTrustEvaluator`, the federation documents of the issuer and of its superiors; the status list the credential points at | Requested from the issuer's host, its superiors and the status list's host, at every verification; the library caches none of them, unless you set `decisionCacheTime`, which skips the federation's for an issuer trusted in the last minutes (§5) |
| Result | `Verified(claims)` — the requested claims that are present (with `claim_sets`, those of the first combination satisfied; for a query without `claims`, the claims the holder disclosed) plus `iss` and `vct`; the rest of the SD-JWT VC envelope (`cnf`, `status`, `sub`, `aud`, `exp`, `nbf`, `iat`, `jti`, `_sd_alg`) never, see §4 — or `Rejected(reason)` | Returned to your application; recorded on the transaction |

**Whether the response is encrypted depends on the profile you select.** `ItWalletProfile`, the
default, mandates `direct_post.jwt`: the response is a JWE (ECDH-ES with A256GCM or A128GCM) and
is unreadable to anything between wallet and verifier. `ArfBaselineProfile` uses plain
`direct_post`, so on that profile the presentation is protected by TLS alone, exactly like any
other form post. If you switch profiles, this is the property you are switching.
`AgeVerificationFlow` has no choice to offer: the EU Age Verification Profile posts the response
in plain, under TLS alone.

The credential itself — the issuer-signed JWT, the disclosures, the key-binding JWT — is
never written down. It exists as a local variable for the duration of one call and is
gone when that call returns.

**Selective disclosure is the mechanism that keeps this small.** You ask for claim paths
in the DCQL query; the wallet discloses those and withholds the rest. What comes back is
those claims plus `iss` and `vct`, which name the issuer and the credential type and are
the same for every holder of it — not the whole credential. Ask for a boolean
entitlement and an expiry date, and a boolean and a date are what you get. A claim the
issuer made selectively disclosable and the query did not ask for — a diagnosis, a
percentage of invalidity — is not withheld by our good manners: a conformant wallet does
not transmit it. A claim the issuer put in the credential's plaintext travels with every
presentation, whatever the query asks; the verifier leaves it out of the outcome, but
cannot stop it arriving. And if a wallet discloses more than the query asked for, the
surplus is dropped before the outcome is returned: what reaches you is what you asked
for, whatever the wallet sent.

**An age verification hands over one value.** With the request `forAgeOver(18)` builds,
`AgeVerificationFlow` asks an mdoc for `age_over_18`, and what reaches you is
`{"eu.europa.ec.av.1": {"age_over_18": true}}`, or `false`: no `iss` and no `vct`, which an mdoc
does not have. The rest of the document stays in the verifier, although it is there: the
holder's device key and the issuer's signature, either of which would link two presentations of
one document; salted digests of the elements that were not disclosed; and the dates. The last
day of validity can be the holder's birthday, since an issuer may end a Proof of Age on the day
it stops being accurate, as AltID's guide says it does (2.2.2). Neither an outcome nor a
rejection `detail` carries any of these. That the value is a boolean is up to the issuer you
trust: the verifier does not check it, and a text or a number the issuer signed would reach you
as such. Compare it with `true`, as the README does, and nothing else passes.

## 3. What is retained, and for how long

This is the section that matters, so it is stated plainly rather than favourably.

**The transaction store** holds, per in-flight verification: the transaction id, the nonce,
the state, the creation and expiry instants, the request that was made, the flow mode, a
hash of the poll token that reads the outcome, a hash of the same-device response code
where applicable, the transaction's own response-decryption key until the wallet's
response arrives (or the transaction expires), and **the outcome**. For a successful
verification the outcome carries **the claims `Verified` hands over** (§2) — they have to
survive between the wallet's POST and your application's read of `awaitOutcome`, because
those are two separate HTTP exchanges.

For a rejection what persists is the reason code **and `detail`**, for the same lifetime.
Every `detail` this library writes is a fixed phrase, with two exceptions worth knowing. When a
`metadata_policy` refuses an issuer, `FederationTrustEvaluator` adds the entity type and the
parameter, read from statements already verified and cut to 48 characters each: never a value.
And if you supply your own `TrustEvaluator`, the text your implementation puts in
`TrustDecision.Untrusted(reason)` becomes the `detail` — cut to 200 characters, control
characters and line separators replaced, otherwise as written — and is stored with the
transaction. So is whatever your own `CredentialVerifier`, if you replace the library's,
puts in its rejections. Keep personal data out of both. A custom `StatusChecker` cannot do
this — it returns an enum, and the `detail` for a status failure is written here.

For an error the wallet reports, what persists is its code and up to 256 characters of its
`error_description`: text written by whoever posted the response.

So: the presentation is not retained, the claims and the diagnostic text briefly are. No
read returns them after the transaction's `expiresAt` (creation plus
`transactionTimeToLive` of `RelyingPartyConfiguration` or `AgeVerificationConfiguration`, five
minutes by default, one hour at most), on any store: past it a verified outcome reads
`Expired`, and a rejection keeps its reason without its detail, a wallet error its code without
its description (a same-device one whose browser never came back reads `Expired`). The default
`InMemoryTransactionStore` holds them in the process heap and redacts the entry within 30
seconds of expiry, even in an idle process, then removes it a minute later. The claims are never
written to disk by this library, and the starter refuses a multipart body on its endpoints
before anything reads it, since the servlet container would write what a wallet sent to temporary
files. The diagnostic text does leave the transaction: the Spring
starter logs the reason and the `detail` of every rejection, and the code of every wallet error,
and there it lives as long as your logs do.

**If you plug in a shared store** — Redis, a database, anything that outlives the
process — you are putting those claims on that infrastructure, and it becomes part of your
processing: encryption at rest, no persistence to disk where avoidable, no backups of that
keyspace, retention no longer than the transaction. The `TransactionStore` interface exists
so you can do this; the consequences are yours.

**Verification receipts** (`VerificationReceipts`) are the artifact designed to be kept.
A receipt is a signed JWT carrying: the issuer (your client id), the transaction id as
`jti`, the issue time, `outcome` (`verified` or `rejected`), `entitled` (a boolean), the
claim paths that were **requested**, and a SHA-256 hash of the request. The hash is unsalted
and covers the whole DCQL query, `values` included: when a query names a value particular to
one person (a birth date, a name), whoever holds a `verified` receipt and knows the query's
shape can recover it by trying candidates, and receipts for the same query share the hash. It
records that a verification happened and how it came out. The two are different facts: `outcome` is the
library's, whether the presentation verified; `entitled` is **yours**, your verdict on the
disclosed claims, which you pass when you issue the receipt
(`ReceiptOutcome.VERIFIED_ENTITLED`, `VERIFIED_NOT_ENTITLED` or `REJECTED`). A card that
verifies and says `constant_attendance_allowance: false` is verified and not entitled, and
its receipt should say so — so issue it after your entitlement rule has run, not on the
first poll that reads `Verified`. **No claim value is written in it** (for a query with
`values`, see the hash above), so it is the
thing a venue archives instead of a copy of someone's medical paperwork — under the
retention rules in §6, because a receipt linked to a person is still personal data.

## 4. Design decisions behind the properties

- **The nonce is single-use.** A replayed response is rejected as `REPLAY`, and nothing in
  the protocol carries across transactions.
- **The outcome is an allowlist, and carries no stable identifier from the SD-JWT envelope.**
  What `Verified` hands over is built up from what was asked for, not cut down from what
  arrived: the requested claims that are present (with `claim_sets`, those of the first
  combination satisfied; for a query without `claims`, the claims the holder disclosed), plus
  `iss` and `vct`. An issuer's plaintext claim nobody asked for does not reach you, nor does a
  wallet's surplus disclosure. On top of that the envelope is removed whatever was asked: `cnf`,
  `status`, `sub`, `aud`, `exp`, `nbf`, `iat`, `jti`, `_sd_alg`. Two of those would survive
  every presentation — `cnf.jwk`, the holder's public key, and `status.status_list.idx`, the
  credential's slot in its issuer's revocation list — and the dates, with `iss` and `vct`,
  single out one credential almost as surely. They exist for verification; the library is done
  with them by the time it answers, and passing them on would hand whoever is downstream a way
  to link two checkouts, at different venues and months apart, to one person. Note the scope: a
  claim path YOU request can of course be an identifier — a document number is one — and the
  library will faithfully return what the wallet discloses for it.
- **Only the checkout, or the browser that came back, reads an outcome.** The transaction id
  is public — it is in the QR code — so it reads nothing: `awaitOutcome` takes a poll token
  that appears in no QR code, request or URL, and of which the store keeps only a hash.
  Same-device, the token that reads is handed to the browser that came back from the
  wallet, and the one that started the transaction stops reading, so a transaction started
  by one party and completed by someone else's wallet never shows that person's claims to
  the party who started it (SECURITY.md, boundary 2). Cross-device there is no such return,
  and in an age verification there never is: whoever started the transaction reads the outcome,
  whoever answered it (boundary 5).
- **No counters, no history, no profiles.** There is no per-person state of any kind, not
  even for abuse prevention. That is a deliberate refusal, not an omission.
- **Rejection reasons are coarse by design.** `RejectionReason` is a small enum of outcome
  categories — no claim values, nothing about the credential's content, nothing that turns
  the endpoint into a probe for what a person's credential says.
- **Diagnostic detail stays server-side at the HTTP boundary.** The Spring endpoint answers
  the wallet with the HTTP status IT-Wallet 1.4.7 §12.2.1.6.1 tabulates and one fixed
  description per status, and keeps the reason code and `detail` in the log, bounded to
  one line. That holds for what reaches the controller: a request Spring or the servlet
  container refuses before then gets their own error answer, without the endpoints'
  `Cache-Control: no-store`, and is logged as they decide, a stack trace included. A form
  that cannot be decoded is the exception: the endpoints answer it with their own 400 and log
  one fixed phrase, with nothing taken from the request.
- **On the IT-Wallet profile, responses are encrypted and not merely signed.** `direct_post.jwt`
  with ECDH-ES and A256GCM or A128GCM: the presentation is unreadable to anything between wallet
  and verifier. Each transaction publishes an encryption key of its own, whose private half
  leaves the store when the response arrives, so a response captured today cannot be read with a
  key stolen later. The exception is the optional static `responseEncryptionKey`, for wallets
  that take the key from the federation: whoever steals it can read every response encrypted to
  it. Encryption is a property of that profile, not of the library — `ArfBaselineProfile` and
  `AgeVerificationFlow` have the response posted in the clear over TLS.

## 5. Known limits

An honest list is more useful than a short one.

1. **The claims a verification returns sit in the transaction store for the transaction's
   lifetime.** See §3. Unavoidable in a polling architecture; bounded, but not zero.
2. **`VerificationResult.Rejected.detail` travels with the result.** It is diagnostic text,
   not a log-only string: a caller holding the result can read it. Do not surface it to the
   person at the checkout, and do not put it in anything user-facing.
3. **Once we hand you the claims, what happens to them is yours.** `Verified(claims)` is a
   value in your process. This library cannot prevent your application from logging it,
   storing it, or sending it somewhere. The `toString` of the claims and of a presentation
   leaves the values out, so that a log line written without thinking does not carry them; the
   claims themselves are a plain JSON object, and print whole. Nothing here substitutes for your
   own review of what you do with the result.
4. **Trust evaluation and revocation checking leak metadata.** Fetching a status list
   tells whoever serves it that someone, at your address, is checking a credential at that
   moment. The format hides the index in a large list, but that depends on the issuer
   publishing large, shared ones, which the library does not check: an issuer that gives each
   credential a URI of its own, or a tiny list, learns which credential was checked, when and
   from where. With `FederationTrustEvaluator`, every verification also contacts the issuer's
   host and every superior, and the direct superior is asked about the issuer by name: they
   learn that your server is verifying one of that issuer's credentials, and when, and an
   `iss` unique to a credential would identify it. The evaluator's `decisionCacheTime`, off by
   default and 15 minutes at most, spares them the verifications that follow one already made for
   the same issuer; a short-lived cache in your `StatusListFetcher` or `FederationFetcher` does as
   much for whoever serves those documents. Either reduces the repeated signal, not the first, and
   a revocation or a withdrawal is then heard later by as much.
5. **Only the credential's own issuer may answer for its status.** The status list token is
   validated before it is believed — signature against the issuer's trusted keys, `typ`,
   `sub` against the referenced URI, and expiry, with a minute of tolerance for the clocks.
   The specification allows a credential to point at a *separate* status issuer but defines
   no way to trust one, so this library refuses those: the answer is `UNKNOWN`, and
   `UNKNOWN` is a rejection. **If your population's credentials delegate their status lists
   to a third party, every one of those verifications fails** — a denied entitlement, not a
   warning. Check this against a real credential before deploying, and tell us if you hit
   it: there is no setting for it today, and only a `StatusChecker` of your own can accept
   such a list.
6. **A status list older than a day stops counting as an answer.** The draft only
   *recommends* `exp`, so a compliant token can carry none and would never go stale —
   a captured "nobody is revoked" list could then be replayed indefinitely. The freshness
   policy runs on `iat` instead, which the draft requires. The default window is 24 hours
   and is configurable: shorten it if your issuer republishes more often, but note that
   past the window every verification fails rather than degrading, so a status endpoint
   that stops republishing becomes denied entitlements within a day.
7. **`StatusListFetcher` is yours, and this library cannot see past it.** Validation stops
   at the token; your fetcher enforces TLS and certificate validation, or nothing does.
   `HttpDocumentFetcher` is the library's own, and gets right both things below, within the
   limits SECURITY.md boundary 1 states; a fetcher you write yourself has to. Give the status
   lists one of their own, not the federation's.

   Two things to get right in that fetcher. **Set
   aggressive connect and read timeouts**: the URI comes from the credential, so a slow or
   unreachable status endpoint stalls a checkout, and TLS does nothing to bound that wait —
   the failure then degrades to `UNKNOWN`, which is a rejection, so a hanging endpoint
   turns into denied entitlements. **And decide what your fetcher is allowed to reach**: it
   dereferences a URL that arrived inside a credential. The verification order limits this
   — trust chain and issuer signature are checked before the status call, so the URI comes
   from an issuer you already trust — and the library holds the URI to the shape rule of
   SECURITY.md boundary 1 before your fetcher sees it: https, a hostname, no userinfo, no
   IP literal but loopback. But it never resolves the name, and a fetcher able to reach
   arbitrary hosts is one compromised issuer away from being a request-forgery tool inside
   your network. An allow-list of expected status hosts costs nothing.
8. **Revocation is checked only through a Token Status List, in plaintext.** Two
   consequences, both of them denials or blind spots rather than silent acceptance:
   - A credential whose `status` carries another mechanism and no `status_list` — IT-Wallet's
     `status_assertion` or `status_attestation` — is rejected at every presentation
     (`STATUS_CHECK_FAILED`, "status mechanism not supported"). The production disability
     card issuer's entity configuration, as served on 2026-09-24, advertises exactly those
     endpoints and no status list. Check what your population's credentials carry before
     deploying.
   - SD-JWT VC forbids an issuer to make `iss`, `nbf`, `exp`, `cnf`, `vct`,
     `vct#integrity` or `status` selectively disclosable, and the verifier refuses a
     presentation that discloses one of them, or `_sd_alg` (`MALFORMED`): every check reads
     them from the signed payload, where a disclosable claim is only a digest. A disclosure
     the holder WITHHOLDS cannot be recognised, since a digest is opaque. For `exp` that
     changes nothing — a credential without a plaintext `exp` is refused anyway — but a
     withheld `status` looks exactly like a credential that has none, and is not checked.
     Only a non-conformant issuer can produce this; only the issuer can close it.
9. **Receipts are signed with the request-signing key.** A request object lives five minutes
   by default — `RelyingPartyConfiguration.transactionTimeToLive`, which the request object's
   `exp` follows;
   a receipt is archived for years. When that key is rotated — and it should be — every
   receipt already issued verifies only against the retired public key, so whoever archives
   receipts must keep the history of the RP's published keys, and this library offers no
   function that verifies a receipt for them. A dedicated receipt key, rotated on its own
   schedule as the federation key already is, is the fix. It is an API change that has not
   been made: neither 0.3.0 nor the code after it has a receipt key. (Third review,
   2026-09-02.)
10. **Pre-alpha.** The API is not frozen and this library has not been independently audited.

## 6. What you still have to do

Zilath handles the cryptography and the minimisation. It does not handle your obligations:

- **Treat the outcome as special-category data.** A "yes" on an accessibility entitlement
  reveals the existence of a disability. The CJEU has held that data indirectly revealing
  special-category information falls under Article 9 (Case C-184/20). Minimisation is what
  this library gives you; it is not reclassification.
- **Establish your legal basis**, provide your information notice, and assess whether a
  DPIA is required for your deployment.
- **Do not ask for more claims than the entitlement needs.** The DCQL query is yours to
  write, and the library will faithfully request whatever you put in it. The smallest query
  that answers your question is the one to send.
- **Keep receipts instead of documents — but keep them as personal data.** A receipt
  carries no claim values, and that is not the same as being anonymous. The moment you
  file it against an order, a name or a seat, it says that this person holds an
  accessibility entitlement, and the `requested_claims` paths say which health-related
  attribute you asked about. By the same reasoning as above (C-184/20), that is
  special-category data. So: a defined retention period tied to the event and its
  accounting obligations, access limited to who needs it, deletion when the period ends —
  and no receipt archive that quietly becomes a register of who is disabled.

  Said plainly, because the temptation is real: receipts exist so you have your own signed
  record of a check if someone contests it, not so you can build a list. If you are still receiving
  medical certificates by email, that is the practice to end — a signed receipt is lighter
  and far more defensible than an attachment from two months ago.

## 7. Verifying these claims

| Claim | Where to look |
|---|---|
| The presentation is not retained | `verifier-core/.../SdJwtVcCredentialVerifier.kt` |
| What a transaction holds | `verifier-openid4vp/.../TransactionStore.kt` |
| What a receipt contains | `verifier-openid4vp/.../VerificationReceipts.kt` |
| Reason codes carry no content | `verifier-core/.../CredentialVerifier.kt`, `RejectionReason` |
| Only the requested claims, plus `iss` and `vct`, reach the outcome; never the envelope | `verifier-core/.../ClaimsOutcome.kt`, `outcomeClaims`, `ENVELOPE_CLAIMS` |
| A presentation disclosing a claim SD-JWT VC wants in plaintext (`iss`, `nbf`, `exp`, `cnf`, `vct`, `vct#integrity`, `status`) or `_sd_alg` is refused; `sub`, `aud`, `iat` and `jti` may be disclosed and never reach the outcome | `verifier-core/.../DisclosureChecks.kt`, `checkEnvelopeIsPlaintext` |
| The credential type is the one requested | `verifier-core/.../SdJwtVcCredentialVerifier.kt`, `checkCredentialType` |
| The outcome is read with a poll token, not the transaction id | `verifier-openid4vp/.../VerificationFlow.kt`, `awaitOutcome`, `PollToken` |
| Nothing is handed out past expiry | `verifier-openid4vp/.../Expiry.kt` |
| Detail is kept server-side | `verifier-spring-boot-starter/.../OpenId4VpController.kt` |
| Nonce single use, replay rejected | `verifier-openid4vp/.../TransactionLifecycle.kt` |
| An age verification hands over the requested elements and nothing else of the mdoc | `verifier-mdoc/.../MdocCredentialVerifier.kt` |
| No outbound calls to the project | grep the five library modules for sockets and HTTP clients: the only connection they open is `HttpDocumentFetcher`'s (`verifier-core/.../PinnedTarget.kt`), to the URL it is handed. Every network access goes through `FederationFetcher` and `StatusListFetcher`, interfaces you inject — that class, `HttpFederationFetcher` over it, or your own. (The `demo-checkout` app makes HTTP calls of its own too — its federation documents through `HttpFederationFetcher`, its status lists through `HttpDocumentFetcher`, and its simulated wallet's to the verifier; it is an example, not a published artifact.) |

## References

- Regulation (EU) 2016/679, Articles 5(1)(c) and 9
- CJEU, Case C-184/20 (OT, 1 August 2022) — data indirectly revealing special categories
- Garante per la protezione dei dati personali, opinion no. 368 of 14 October 2021 on the
  European Disability Card (doc. web 9716806): service providers access, by default, only
  the information indispensable to the service
- Garante, decision of 13 May 2010 (doc. web 1729156): showing a document is enough,
  keeping a copy is not permitted
- OpenID4VP 1.0; IT-Wallet technical rules v1.4.7; Directive (EU) 2024/2841
