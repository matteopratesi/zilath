# Security Policy

Zilath decides whether somebody gets something they are entitled to. A flaw here can let a
forged credential through, or turn a person away who had every right to be let in. Both
matter, and reports of either are welcome.

## Reporting a vulnerability

**Do not open a public issue, and do not describe the problem in a pull request.**

Use GitHub's private vulnerability reporting: the **Security** tab of this repository →
*Report a vulnerability*. It is private to the maintainer, and it gives you a place to
attach details without publishing them.

If that form is not available to you for any reason, write to **admin@zilath.dev**.

Please include, as far as you can:

- what an attacker achieves, not only what the code does wrong;
- the shortest sequence of steps that shows it — a failing test is the ideal form;
- which module and version, and whether the online or offline trust path is involved.

Never put the details in a public issue, a pull request, a discussion or a commit message,
not even partially. If you are unsure whether what you found counts as a vulnerability,
treat it as one and use a private channel: it is easy to move a report into the open later,
and impossible to move it back.

## What to expect

This is a side project maintained in evenings and weekends, so the honest numbers are:

- **acknowledgement within 7 days**;
- an assessment, with whether it is accepted and a rough timeline, **within 30 days**.

If a report is accepted you will be credited in the release notes and the commit, unless
you prefer not to be. If it is declined you will be told why, in enough detail to argue
back.

## Scope

The library modules are in scope: `verifier-core`, `verifier-openid4vp`,
`verifier-trust-itwallet`, `verifier-spring-boot-starter` and `verifier-mdoc`.

`demo-checkout` is a demonstration application, **not** production software, and is
explicitly out of scope. Findings there are still welcome as ordinary issues. What it does
and does not do, so that nobody copies it for more than it is:

- Each transaction started from the demo pages is bound to the browser that started it, by a
  random session secret in a cookie (`HttpOnly`, `SameSite=Lax`, `Path=/demo`, `Secure`
  except over plain http on a loopback host). `/demo/wait`, `/demo/qr`,
  `/demo/authorize-url`, `/demo/status`, `/demo/ticket`, `/demo/receipt` and the
  same-device callback `/demo/cb` answer for it only the browser holding it, as the example
  implementation of IT-Wallet 1.4.7 §12.2.1.7 does. Every transaction id the pages
  interpolate is HTML-escaped, and a path variable outside the transaction id alphabet is
  refused before the flow is asked: 404, or 401 from `/demo/cb` and the status `unknown` from
  `/demo/status`.
- The conformance endpoints are separate. A transaction started through
  `/conformance/start` is not registered with the demo pages; after its same-device return
  the callback hands the returning user-agent the token that reads the outcome.
- The receipt is signed when the ticket or the receipt page is first opened after the
  transaction has ended, and records the demo's verdict. Only the simulated disability card has
  an entitlement rule: with the default PID every verified credential is entitled.
- Revocation is checked as in a deployment: the starter's `OAuthStatusListChecker`, on a
  `StatusListFetcher` that reaches the same addresses as the federation fetcher. Under
  `ZILATH_INSECURE_TLS` that is loopback only: the federation fetcher also insists on a loopback
  name, the status list one takes any name that resolves to loopback alone, as the conformance
  tool's `credential-issuer.wct.example.org` does, once the hosts entry its README asks for is
  in place.
- Trust on first use of the anchor's keys (`ZILATH_TRUST_ANCHOR_TOFU`) and disabled TLS
  checks (`ZILATH_INSECURE_TLS`) exist for the conformance tool's local, ephemeral anchor,
  and for nothing else.

## Boundaries the library does not defend

Stated up front, because a boundary you did not know about is the one that gets you. These
are not bugs; a report about them will be closed with a pointer here. This page describes the
`main` branch: what the last release does otherwise is under `[Unreleased]` in the
[changelog](CHANGELOG.md).

1. **Network destinations belong to your fetcher.** `FederationFetcher` and
   `StatusListFetcher` receive URLs derived from attacker-influenced content: entity
   identifiers and fetch endpoints read from federation documents not yet verified, and the
   status list URI a credential's issuer chose. The library holds both to one *shape* rule
   before either fetcher sees them — https with a hostname, no userinfo, no fragment, no IP
   literal or all-numeric host except loopback, plain http only to the loopback names — and
   a credential whose status list URI breaks it is rejected (`STATUS_CHECK_FAILED`) without
   a fetch. But that rule never resolves names, so it cannot tell a legitimate host from one
   pointing into your network, nor from a name that some resolvers read as an address
   (`0x7f000001`). The rest of the boundary is the fetcher's: `HttpDocumentFetcher` (a
   `StatusListFetcher`) and `HttpFederationFetcher` hold it — every address the host
   resolves to must be globally routable, and the connection goes to one of those addresses
   and to no other, so a resolver that changes its answer after the check (DNS rebinding)
   has nothing to change; at most 4 of those addresses are tried, and none after a refused
   certificate; no redirect is followed; connect time, the whole fetch with its name lookup,
   and response size, before and after a gzip one is inflated, are bounded — or write one of
   your own that does. They use none of the JVM's proxy settings: a deployment that must
   reach the internet through a proxy needs a fetcher of its own, and then the proxy's rules
   are the boundary. A lookup cannot be stopped, so a fetcher runs at most 16 at a time for
   names that come from documents nobody has verified; the hosts of the trust anchor have
   room of their own, and so have those of chains that validated, the last 64, for as long
   as the chain they were on is valid. While strangers' names hold the 16, any other issuer
   is refused, never trusted on the chain it carries: one never seen, or not seen for longer
   than its chain lasts. A fetcher that wraps `HttpFederationFetcher` gets no such room, and
   the status lists should have an `HttpDocumentFetcher` of their own.
2. **Transaction identifiers are public; poll tokens are not.** A transaction id is in the
   QR code, in `state`, in the request and response URIs and in the same-device link:
   anyone who sees the checkout's screen has it. It authorises posting to the OpenID4VP
   response endpoint, which is unauthenticated by protocol design. The first response to an
   open transaction records its outcome, whoever posts it, so anyone holding the id can end
   a transaction with an `error` before the wallet answers: a denial the protocol allows.
   The id never authorises reading an outcome. `awaitOutcome` takes the `PollToken` that
   `start()` returns to the checkout or, same-device, that `consumeResponseCode` hands the
   user-agent that came back; a wrong token reads `Unknown`, as a transaction that does not
   exist would. The flow keeps only the token's hash. Where the token lives — a server-side
   session, an HttpOnly cookie, never a URL or a log — and which browser a checkout page
   answers are the application's to decide. So is the same-device return:
   `consumeResponseCode` asks for nothing the redirect URL does not carry, so before calling
   it check that the returning browser holds the session that started the transaction, and
   otherwise leave the code unspent.
3. **The default transaction store is in-memory** and single-process. It is not durable and
   not shared across nodes, and by default it holds at most 10,000 transactions: `start()`
   allocates one for whoever reaches the page that calls it, so rate-limit that page or bind
   it to a session. A response to a transaction can cost outbound fetches too: with
   `FederationTrustEvaluator`, the documents of a trust chain, up to 12 with the default
   settings, fetched before the issuer's signature is checked and some of them from hosts
   the sender names, and, for a presentation that passes the checks before it, a status
   list. That is one more reason to limit the page that starts transactions. The library
   caches no status list, and a trusted issuer only if you set `decisionCacheTime`, which
   does nothing for the issuers a stranger makes up. A clustered deployment needs its own
   `TransactionStore` — the starter uses the application's bean when there is one — with the
   properties listed in that interface's documentation. The ids it is asked for come from
   the URL of requests nobody has authenticated; only those of the shape the flows generate
   reach it. Give a store one flow of each kind: two flows with the same client id and
   response URI base are not told apart, and either completes the other's transactions under
   its own trust and status rules. The digest that ends a transaction id is made of public
   values and authenticates nothing.
4. **Trust anchors are yours to configure.** The library verifies chains against the anchor
   keys you give it, and never updates them from what the anchor publishes: when the anchor
   announces a new key, add it beside the old one before the anchor starts signing with it,
   and remove the old one only once the anchor has dropped it, or every credential under the
   anchor is refused. It has no opinion about which federation deserves that trust. Within
   the federation, an issuer is trusted for the credential types its metadata lists in
   `credential_configurations_supported`, after its superiors' `metadata_policy`. Trust
   marks are not checked, so a member in any role that lists a type in its own configuration
   is trusted for it, unless a superior's policy removes it. A superior's metadata, policy
   or withdrawal binds an entity only on chains through that superior's statement: another
   member allowed to have subordinates can vouch for the same entity, unless the anchor's
   `max_path_length` or `allowed_entity_types` on every member prevents it (where all your
   issuers sit directly under the anchor, `maxChainLength = 2` does too). A `trust_chain`
   carried by a credential is refreshed online, so that a statement the superior has
   withdrawn counts as a revocation. With `offlineFallback = true`, and only when the
   federation could not be reached, each superior on the carried chain is asked, and the
   carried copy stands in for one that does not answer: a withdrawal is missed for as long
   as the superior that withdrew it cannot be reached. Only a 404 or a 410 says that a
   document is withdrawn: any other status counts as no answer, the 429 of a federation that
   throttles you included, and the responses of strangers can bring you to that. A
   `decisionCacheTime` keeps the issuers trusted in the last minutes verified without a
   fetch; it is off by default, since a withdrawal is then heard later by as much, 15
   minutes at most. The issuer's own configuration is taken from the credential too, up to
   its `exp` (a year away for the production issuer), so a credential key the issuer has
   rotated out counts while its host is down. Once that host has answered in a chain that
   validated, the evaluator uses what it served instead, until that expires; this memory
   belongs to the evaluator, holds 64 issuers and starts empty, so keep one for the life of
   the application. A warning in the log names the entities that did not answer. An
   interrupt or a spent `maxEvaluationTime` is not an outage: the issuer is untrusted. Nor
   is a refused lookup: another superior is tried, never the carried chain. After an issuer
   changes its federation key, an outage of both it and its superior leaves its earlier
   credentials untrusted until the superior answers. With `offlineFallback`,
   `maxEvaluationTime` must leave room for the time the documents that arrive take, and for
   one timeout of the fetcher for each that does not, those of the other superiors listed
   along the chain included; two entities on one host count twice. With the fetcher's
   default timeout, the default covers an issuer under one intermediate with no other
   superior, when the documents that arrive take less than ten seconds in all. More time
   does not raise the limit of 12 fetches, or of one walk of `maxChainLength` when that
   takes more: an evaluation that needs others leaves the issuer untrusted.
5. **An age verification is about whoever answered, who may not be your customer.** First, what
   it says of them is in the claim and not in the outcome: `Verified` means that the document
   is genuine and answers this request, `age_over_18` may be `false`, and the application must let
   somebody through only when it has read `true`. Then, whose age it is: the EU Age
   Verification Profile, which `AgeVerificationFlow` follows, authenticates neither side of the
   screen. The request is not signed, so the wallet knows who asks only by the address it
   answers to; and nothing ties the answer to the browser that started. Whoever gets the link
   or the QR code can answer it: an adult for a minor who sends it on, or the visitor of
   another site that shows your link as its own. The library makes an answer good for one
   transaction, once, and for the time to live, five minutes by default: a shorter one narrows
   the window and closes nothing. The response is protected by TLS alone.
6. **X.509 issuer trust is the list you configure, and nothing on it is checked for
   revocation.** `X509TrustEvaluator` asks no CRL and no OCSP responder: to stop trusting a
   signer, take it off the list. A CA on the list vouches for everyone it certifies, a web
   server included, since the library does not look at the extended key usage, not even at a
   critical one that names another purpose: AltID's test certificate names none of a document
   signer. An entry on the list only adds trust, it never takes any away: one for a signer whose CA
   is listed too does not limit that signer, neither with fewer document types nor with none, and
   the one way to exclude it is to remove the CA. Where an issuer's CA marks its document
   signers (for an mDL, `1.0.18013.5.1.2`), a `TrustEvaluator` of your own can require it.
   Where the signer's certificate comes from a public CA, as AltID's production one does, put
   the signer's own certificate on the list. Keep a test environment's certificate off a
   production list: with it, whoever can get an attestation from that environment passes.
   `X509TrustEvaluator` answers for an mdoc only: every SD-JWT VC given to it is untrusted.
   `verifier-mdoc` checks no status of the document either: one that carries a `status` is
   rejected.
7. **An mdoc is held to the instant of your clock.** There is no tolerance: a server whose clock
   is behind refuses a document that has just become valid, and one that is ahead refuses the
   last moments of another. Keep it synchronised.
8. **Multipaz, under `verifier-mdoc`, writes to standard output.** A document whose `status` is
   malformed makes it log a warning before any signature is checked, so whoever answers a
   transaction can write that line. Set `org.multipaz.util.Logger.logPrinter` to send it elsewhere,
   and never set the `MULTIPAZ_DEBUG` environment variable in production: with it, the malformed
   item is logged as well.
9. **What reads a request before the starter's controllers logs it as it decides.** The two POST
   endpoints keep a form the container cannot decode out of the log. A filter of the application
   that reads the parameters first meets the container's exception, which quotes the raw value.

## Production readiness

**0.3.0 cannot verify any genuine European Disability Card in the production IT-Wallet
configuration**: trust anchored to `https://ta.wallet.ipzs.it`, `FederationTrustEvaluator`
resolving the chain online, `ItWalletProfile`, `OAuthStatusListChecker`. The fourth
internal review ran that configuration twice, independently, against the real documents of
the IPZS federation, and every card of the issuer the anchor lists would have been refused.
The anchor's `metadata_policy` for wallet providers was applied to an issuer that publishes
no wallet provider metadata, so the chain ended untrusted; past that gate, a status list
token in the IT-Wallet form, which carries no `iss`, was refused. The regulatory piece is
missing as well — private relying parties are not yet admitted to verify the card in
production — but this failure did not depend on it, and would have remained once they are.

Since 0.4.0 the library can verify such a card as far as
`verifier-trust-itwallet/src/test/kotlin/dev/zilath/verifier/trust/ProductionCedEndToEndTest.kt`
shows: a card shaped as IT-Wallet 1.4.6 writes it, with a Token Status List reference,
verified from one end to the other against the production federation documents as served on
2026-09-24, and the same card rejected once revoked in its list. That test does not show:

- **a card IPZS actually issued, or a real wallet.** Neither has been through the library.
  The card is synthetic. The federation's private keys are not ours, so the three documents
  are re-signed with substitute keys under their real `kid`s, every other claim unchanged
  (the trust decision on the untouched documents is `IpzsProductionChainTest`), and the
  status list token is one the test signs with the issuer's key: the issuer publishes no
  status list.
- **a card whose status is not a status list.** The issuer's entity configuration
  advertises a `status_assertion_endpoint` and a `status_attestation_endpoint`, not a status
  list. Only Token Status List is evaluated; a card whose `status` carries only an assertion
  or an attestation is rejected (`STATUS_CHECK_FAILED`, "status mechanism not supported").
  Which form the issuer's cards carry has not been observed.
- **a card that embeds its trust chain.** IT-Wallet lets an issuer put its `trust_chain` in
  the credential's header; that issuer's entity configuration alone is 39,668 characters,
  and Nimbus JOSE+JWT refuses any JOSE header over 20,000, a limit that is not configurable.
  Such a card is rejected (`MALFORMED`, "issuer JWT header exceeds the parser limit"). The
  test's card carries no chain, which is resolved online.

**The production anchor decides more than which issuers it lists.** Its statement about the
disability card issuer lasts 24 hours exactly, the longest `FederationTrustEvaluator` accepts by
default, with a minute of tolerance: were it to last longer, that issuer would be refused until you
raise `maxStatementLifetime`. And its `metadata_policy` is applied to every section of metadata an
issuer publishes, its other roles included: a section that breaks the policy leaves the issuer
untrusted, even one that has nothing to do with credentials. The `detail` names the entity type
and the parameter.

**An issuer that changes its key turns its earlier cards away.** A credential, or a status list
token, verifies only with a key in the issuer's current resolved `jwks`: historical keys are not
read, so once the issuer drops a key, every card signed under it is refused.

**A relying party with an `openid_federation:` client id publishes its URIs as bases.** The
`request_uris`, `response_uris` and `redirect_uris` it attests are the configured bases, and
what it sends appends the transaction id: a wallet that compares them for equality would refuse
it. Which comparison a wallet makes has not been observed.

**An object or array the issuer signed empty and padded with decoy digests is refused** when the
query names it (`QUERY_NOT_SATISFIED`): it cannot be told from one whose content was withheld.

**Age verification has met one wallet, in its test environment.** The response the tests replay
was made by the app "AltID StableTest", build 1.3.0, on 2026-12-18, and
`verifier-mdoc/src/test/kotlin/dev/zilath/verifier/mdoc/AgeVerificationFlowEndToEndTest.kt`
passes it through the flow and the verifier. That response answered a request of the same shape
made by a trial server. On 2026-12-23 the same app answered two links that `AgeVerificationFlow`
wrote, one under `av://` and one under the app's own link, and both answers were `Verified`; that
was a trial by hand, which no test repeats. None of this shows:

- **AltID in production.** Its issuer certificate is another one, issued by a public CA where
  the test one is self-signed. No attestation signed under it has been through the library.
- **any other wallet.** The other responses in the tests are built by the tests, except the
  example in AltID's guide, which does not verify.

## Cryptographic review

The cryptography and trust chain have had five internal reviews, none of them independent.
After the first three every finding that concerned the library modules was fixed and is
covered by tests here; the two exceptions are named where they occur, and the design limits
deliberately left open are listed in `docs/privacy-by-design.md`:

- **2026-08-29** — an adversarial audit across the whole codebase, nine lenses with paired
  opposed reviewers. Of roughly 23 distinct findings, 21 were fixed; the remaining two
  were limits of the `gate-check` demo application, which has since been removed from the
  repository — they were not fixed, they left with the module.
- **2026-08-30** — a targeted review of signatures, encryption, hashing, nonces and the
  federation trust chain: every `main` source of the four library modules, read in full.
  Three findings, all fixed: an SSRF in the online trust-chain resolution, response-JWE
  confinement, and a missing clock tolerance on credential `exp`/`nbf`.
- **2026-09-02** — a third reading of the same, unchanged code, all four library modules in
  full, with two suspected findings tested against the running library rather than argued.
  Nothing cryptographic was wrong. What it found sat around the cryptography: the claims
  handed to the application still carried `iat`, `exp` and `nbf` — stable per credential and
  so a handle for linking two verifications of one person — while only `cnf` and `status`
  were being stripped; the rule refusing IP-literal hosts in the trust-chain walk missed the
  forms the JVM resolver accepts (`https://2130706433/` is 127.0.0.1); and a rejection
  `detail` passed through a dependency's exception message, harmless today only because that
  message happens to be null. All three fixed, each with a test that fails against the
  previous code. One design limit left open and documented: receipts are signed with the
  request-signing key (`docs/privacy-by-design.md`, known limits).

The fourth, from 2026-09-04 to 2026-09-24, read 0.3.0 and was the first to test it against
the real federation rather than against fixtures written by the same hands as the code:

- **What it used.** The documents of the production IT-Wallet federation — the IPZS trust
  anchor's entity configuration and subordinate list, its statement about the disability
  card issuer, that issuer's entity configuration — fetched with read-only GET requests and
  replayed unmodified. They are in the test fixtures of `verifier-core`, under
  `src/testFixtures/resources/dev/zilath/verifier/ipzs-2026-09-24/`, with their provenance.
- **How.** Seventeen lenses with a mandate each, two more where a completeness critic found
  the first pass thin (custom transaction stores; whether a genuine card verifies end to
  end). Every finding went through an adversarial judge that tried first to refute it, and
  the critical and high ones through a separate reproducer with a probe of its own. 83
  findings confirmed, 64 of them on an execution with its log; findings below high had, as a
  rule, no separate reproducer.
- **What it found**, among others: 0.3.0 verified no genuine disability card in the
  production configuration (above); a verification's outcome, claims included, could be
  read with the transaction id, which is in the QR code; `Verified` came back for a
  presentation that disclosed none of the claims asked for; an issuer was trusted for every
  credential type, whatever its role; a `trust_chain` carried by a credential was never
  refreshed, so a withdrawn issuer stayed trusted until the statements it carried expired;
  the status list URI reached the fetcher without the shape rule this file claimed for it.
  In the demo, out of scope, the ticket page showed a holder's name and entitlement to
  anyone who had the transaction id.
- **Where it stands.** The fixes are released in 0.4.0, and the changelog's 0.4.0 section
  lists them. What was left open is stated where it
  applies: the boundaries and the section on production readiness above, and the known
  limits in `docs/privacy-by-design.md`.

The fifth, on 2026-12-23, read the code of 0.6.0 before its release, `verifier-mdoc` and
`AgeVerificationFlow` included, which no review had covered. In the default configuration no forged,
replayed or borrowed credential came out as `Verified`: shown from one end to the other for
IT-Wallet credentials, with the starter, the federation and the status lists connected, and piece by
piece for age verification. Over a hundred findings were confirmed, three of them high, all in the
document fetcher: a stranger could keep verifications from completing, or burn CPU. The high and the
medium ones are fixed in 0.6.0, the low ones there or in the version after it; what was left as it
is, is stated where it applies, here, in `docs/privacy-by-design.md` or in
`docs/note-divergenze.md`.

The reports themselves are working notes and are not published. **None of the five was
independent**: the code and its reviews come from the same hands, which catches slips and
cannot catch blind spots.

**There has been no external review.** Until there is, treat this library as promising
rather than proven, and say so to anyone who asks. If you are in a position to perform one,
that offer would be worth more to this project than any feature.
