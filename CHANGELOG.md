# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

Until 1.0.0 the public API may change between minor versions. Anything that changes what a
verifier accepts or rejects is called out explicitly, because that is the kind of change
that can silently let something through.

## [0.7.0] — 2026-12-25

The low findings of the review 0.6.0 came out of. Some of it refuses more, some less.

A minor, not a patch: code compiled against 0.6.0 must be recompiled, and a configuration it
accepted may be refused at startup (**Breaking**). Whoever trusts issuers for SD-JWT VC credentials
should move to this release: in 0.6.0 one of them could keep a thread busy for over 20 seconds with
a 16 KB presentation (**Security**).

### Breaking

- New last parameters, each with a default: `decisionCacheTime` of `FederationTrustEvaluator`,
  `format` of `IssuerTrustInput`, and `policyUri`, `logoUri` and `tosUri` of `RpFederationConfig` and
  of the starter's `Federation`. Kotlin sources that call these constructors compile as they did;
  Java sources, and calls through a saved reference such as `::IssuerTrustInput`, have to pass the
  new parameters, and binaries do not link.
- **The request, response and same-device callback bases have to be `https` URLs** with a host, a
  port from 1 to 65535 when one is given, a normalized path and no user, query, fragment or final
  slash. Plain `http` is taken for the loopback only (`localhost`, `127.0.0.1`, `[::1]`): elsewhere,
  the local network included, the presentation would travel in clear. A callback of the form
  `myapp://` is refused because any app can register the same scheme, receive the `response_code`
  and read the outcome with it: a native app takes an `https` link it has claimed (Android App
  Links, iOS Universal Links).
- **A relying party configuration that would fail at every use no longer starts**: a blank client
  id, a key whose `key_ops` rule out what it is for, a federation entity id with a port outside 1 to
  65535, a `statementValidity` over 3650 days. And the entity configuration is not built with a
  federation key that is one of the protocol keys or shares a `kid` with one.
- **A DCQL query with a member OpenID4VP 1.0 does not define is refused** when `PresentationRequest`
  is built, by the name of the member. A misspelled `values` was signed, ignored by the wallet and
  never checked. Refused too: `intent_to_retain` outside an mdoc query, and a credential query id
  with anything but letters, digits, `_` and `-`.
- **`X509TrustEvaluator` answers for an mdoc only.** Given to the verifier of SD-JWT VCs, which does
  not tie a certificate to the `iss`, it could trust an issuer under another's name. Code that
  builds an `IssuerTrustInput` for it must set `format = CredentialFormat.MDOC`, as
  `MdocCredentialVerifier` does.
- `VerificationContext` refuses a blank `expectedNonce` and a `keyBindingMaxAge` that is not
  positive; `OAuthStatusListChecker` a `maxAge` that is not positive or is over 3650 days;
  `HttpDocumentFetcher` a timeout over one hour.
- The contract kit for a `TransactionStore` checks that every state and rejection reason reads back
  as it was written, and that ids which differ only in case or by a trailing space are different
  ones: a store that passed may now fail.

### Security — what the verifiers now refuse

- **Keys an issuer does not publish for signing.** A credential no longer verifies with a key whose
  `use` is not `sig`, whose `key_ops`, if it lists any, name neither `verify` nor `sign`, or that is
  `revoked` as `compromised`. One that expired or was superseded still verifies what it signed.
- **A trust chain through an intermediate whose own configuration is expired**, or does not verify
  with a key of its own `jwks`, as OpenID Federation 1.0 §3.2 asks. It says where to ask for
  statements and who its superiors are, and was used without being checked; the statements
  themselves always were, with the keys a superior attests.
- **A subordinate statement that repeats a member name** in `metadata`, `metadata_policy` or
  `constraints`: the parser kept the last one, and dropped without a word what the first
  restricted. And an entity statement whose `exp` or `iat` is too large to be a date.
- **An excluded name written with its trailing dot**, `host.example.com.`, no longer gets past
  `naming_constraints`.
- **In an SD-JWT VC**: a key binding whose `exp` is past or whose `nbf` is to come by more than
  `keyBindingMaxAge`, or with either not a plausible date, such as one in milliseconds; a `cnf.jwk`
  published with its private part, with which anyone could sign; a claim to hand over that still
  holds a `_sd` or a `...` member (`DISCLOSURE_TAMPERED`); a payload that starts with a byte order
  mark; an RSA signature shorter than the key's modulus, whichever security provider the JVM has
  first; a digest that stands twice, also in an array directly inside another
  (`DISCLOSURE_TAMPERED`): repeated at each level, 16 KB from an issuer trusted for the type kept a
  thread busy for over 20 seconds.
- **In an mdoc**: a map key that is a string of indefinite length, which could hide one name behind
  another; below a listed CA, a certificate signed with MD2, MD4, MD5 or SHA-1 or with an RSA key
  under 2048 bits, whatever the JVM's security properties say; a chain entry that is not DER. One
  nested on purpose made `X509TrustEvaluator` throw a `StackOverflowError`.
- **A transaction id of a shape the flows do not generate** is unknown before the `TransactionStore`
  is asked for it.

### Security — logs

- The `toString` of a presentation gives its length and that of `DisclosedClaims` the names of the
  claims, never the values; that of `VerificationContext` leaves the nonce out.
- Unusable trust marks are reported in one warning, and again when they change or come back. With two
  of them, every request for the entity configuration wrote both. The same for a trust chain.
- The starter answers 415 to a multipart body on its wallet endpoints before reading it. The servlet
  container wrote it to temporary files first. An endpoint the application writes itself, as for age
  verification, is not covered: the README says what to set.

### Changed — what is accepted that was refused

- **An issuer whose policy sets a `scope` with `one_of`**, or writes a whole number as `1.0`, is no
  longer untrusted for that. A statement about it may last `maxStatementLifetime` and the minute of
  clock skew: the production anchor's lasts the default exactly, and one second more refused every
  issuer under it.
- **An issuer key whose `key_ops` name, beside `verify` or `sign`, an operation nobody registered.**
  RFC 7517 allows one, and the key was dropped.
- **A federation or a status list server that compresses its answer with gzip** although it was
  asked not to. The size limit and the deadline hold for what comes out as well.
- **A status list token up to a minute past its `exp`**: with a clock a little ahead, every holder
  was refused as each token ended.
- **A requested number matches however it is written**: 18 is 18.0, and never "18". One written in more
  than 1,000 characters matches only the same text.
- **An mdoc under a CA renewed with its key**, when the signer's certificate names the old one by
  serial or key identifier. And one signed with ESP256, ESP384 or ESP512, the names RFC 9864 gives
  to ES256, ES384 and ES512 on their own curves.
- **An mdoc issuer is trusted for the document types of every entry of the list that vouches for
  it**, not only of the nearest. If your list has both a CA and a signer it certifies, the signer's
  entry no longer narrows what the CA's allows: **check the lists that overlap**.
- **An error the wallet sends inside the encrypted response** is recorded as its answer, as one sent
  in clear is. It was a `MALFORMED` response.

### Changed

- A number in the plaintext of an SD-JWT VC is handed over as the issuer signed it: beyond 64 bits,
  or about 17 digits, it was rounded. A `null` at the top level is handed over as a disclosed one
  is, and satisfies a request for that claim, where it read as absent.
- `HttpDocumentFetcher` names itself (`User-Agent: zilath`) and the type it asks for, tries 4
  addresses of a host at most, of both families when it has both, and none after a refused
  certificate, and refuses a port outside 1 to 65535. A host whose four are all down now fails.
- When the `TransactionStore` throws as an outcome is recorded, the update is tried three times in
  all, and the wallet gets its same-device redirect even if a failed one had been written. A
  transaction that has an outcome is answered `REPLAY` whatever state the store gives back.
- The sweep of the in-memory store goes on after an `OutOfMemoryError`, which used to end it, and past
  an entry it fails on, which used to fail the call that had started it.
- A failed `metadata_policy` names the entity type and the parameter, and a statement that lasts too
  long the limit it broke; an mdoc dated outside its signer's certificate has a `detail` of its own,
  and so has a trust anchor that signs with a key you have not configured.
- The entity configuration and `client_metadata` publish keys without their `key_ops`, so a key
  exported by WebCrypto works. It was published as it was, for an operation only its private half
  can do.
- A trust mark or a trust chain whose dates are out of range is left out when it comes from a source,
  and refused at startup when it is configured.
- A leaf certificate outside its validity is logged, once. The request object still carries it.

### Added

- `decisionCacheTime` on `FederationTrustEvaluator`, off by default, 15 minutes at most: a trusted
  decision made from documents all fetched at that time is given again for the same issuer. It
  spares the federation, and the issuer does not see each verification; a withdrawal is heard later
  by as much. Never a refusal, nor anything `offlineFallback` decided.
- `MalformedWalletResponseException`, for a `WalletProfile` to say that it could not decode a
  response: it is rejected as `MALFORMED`, where anything a profile threw was `INTERNAL_ERROR`.
- `CredentialFormat`, which `IssuerTrustInput.format` carries, for a `TrustEvaluator` that serves
  both formats.
- `policyUri`, `logoUri` and `tosUri`, and `zilath.openid4vp.federation.policy-uri`, `logo-uri` and
  `tos-uri`: `https` URLs published in `federation_entity`. IT-Wallet 1.4.7 requires the first two.
- `RpFederationConfig.MAX_STATEMENT_VALIDITY`; and in the starter the bean `openId4VpMultipartFilter`,
  which a bean of the same name replaces.

### Release

- `verify-bundle.sh` verifies the signatures, the signer and the checksums, and that each module has
  its own five files; it only looked for the `.asc`, `.md5` and `.sha1` files. The documentation in
  the javadoc jars is generated without downloading anything.
- `SECURITY.md` names an address for private reports.

## [0.6.0] — 2026-12-24

Age verification: a second flow, for a Proof of Age under the EU Age Verification Profile, and
`verifier-mdoc`, the module that verifies the mdoc it comes in. And the fixes of a security review
of the whole library.

A minor, not a patch: code compiled against 0.5.0 must be recompiled, and a `TransactionStore`
may need room for longer ids (**Breaking**). Most of **Security** reaches whoever verifies SD-JWT
VC credentials alone, and **an application that uses `HttpDocumentFetcher` or
`HttpFederationFetcher` should move to this release**. How to upgrade several nodes is under
**Changed**, with the signed response.

### Breaking

- `MdocRequestBinding`, and `VerificationContext.mdocBinding` as its last parameter, with
  the default `null`. **Source-compatible for Kotlin calls to the constructor and `copy`, not
  for a saved constructor reference, and not binary-compatible**: the new parameter changes
  the constructor and `copy` of `VerificationContext` and adds `component10`, so code compiled
  against 0.5.0 must be recompiled, as it had to for 0.4.0's new parameters.
  Kotlin source that calls the constructor or `copy` compiles as it did. A saved reference to
  the constructor (`::VerificationContext`) does not: its type now has ten parameters, so
  calling it with nine no longer compiles and must pass the new argument. Java source that calls
  the constructor or `copy` must pass the new argument (`null`): the class has no Java
  overloads, so Kotlin's default does not reach Java. Nothing changes for anyone who does not
  verify an mdoc: the SD-JWT VC verifier ignores the field.
- **A claims path for an SD-JWT VC may not contain an array index.** `PresentationRequest`, and a
  `VerificationContext` without an `mdocBinding`, throw `IllegalArgumentException` for one. The
  position was read in the array left after the elements the holder withheld had been removed:
  a genuine holder disclosing only the element asked for was refused, and any holder could bring
  another element to that position. Use `null`, which selects every element, and name the ones
  you ask for in `values`.
- **Transaction ids are 30 characters, not 22**: a `TransactionStore` that keeps them in a column
  of fixed width must allow it. The last 8 are a digest of the flow's client id and response URI
  base, so every node of a deployment must be configured with the same two, and changing either
  makes the transactions open at that moment unknown.
- `OpenId4VpController.requestObjectByPost` and `walletResponse` take the `HttpServletRequest`.
  This concerns only code that calls or overrides them.
- `FederationTrustEvaluator` has a last parameter, `maxEvaluationTime`, 30 seconds by default.
  Kotlin sources compile as they did; Java sources have to pass it, and binaries do not link.

### Security — what a stranger could make the network code do

These are in 0.4.0 and 0.5.0, in `HttpDocumentFetcher` and in `HttpFederationFetcher` over it.
Whoever can present a credential reaches them, before any signature of it is trusted: **an
application that uses either fetcher should move to this release.**

- **Names that do not resolve could keep every issuer out.** A lookup cannot be stopped, a fetcher
  runs 16 at most, and names chosen by whoever presented a credential could hold them all: genuine
  holders were then refused, or, with `offlineFallback`, trusted on the chain their credential
  carries without a word from the federation. There is now one lookup at a time for a host, and
  the hosts of the trust anchor and of chains that validated have room apart.
- **A fetch could outlast its time limit without end.** The limit bounded the wait for each byte,
  and a server that sent its TLS records a byte at a time, or stopped reading, held the thread for
  as long as it liked. The socket is now closed when the time is over.
- **A long URL could hold a processor.** Writing it in ASCII normalizes it, in a time that grows
  with the square of its length for some sequences of characters. A URL over 8 KiB is now refused
  before it is read.

### Security — what counts as an outage of the federation

With `offlineFallback`, off by default:

- **What went wrong on this side no longer counts as an outage.** With all the lookups taken,
  the thread interrupted or an error of the JVM, the chain the credential carries was used
  although no superior had been asked. The issuer is now untrusted, unless another superior it
  lists makes a valid chain.
- **A credential key the issuer rotated out no longer comes back once its host has been seen.**
  When that host does not answer, the latest configuration it served in a chain that validated
  is used, until it expires, rather than the older configuration the credential carries. The
  memory is the evaluator's, holds 64 issuers and starts empty. An issuer that changed its
  federation key within the day has the credentials it issued before refused, while neither it
  nor its superior answers.
- A warning in the log names the entities that did not answer when an issuer is trusted this way.

### Security — what the verifier now refuses

- **A requested object or array whose content was all withheld no longer counts as an answer.**
  A holder asked for `address` could present it with every member withheld: the claim was
  there, as `{}`, and the request counted as satisfied. It now ends `QUERY_NOT_SATISFIED`, at
  whatever depth the content was withheld; under a `null` in the path, the elements emptied
  this way are left out of the claims. An object or array is an answer when it holds a value,
  disclosed or in plaintext, or when the issuer signed it with nothing to disclose. One the
  issuer signed empty and padded with decoy digests is refused as well: the two cannot be told
  apart.
- **Disclosures chained through each other's digests are bounded.** Each was measured on its
  own, and a chain of them could exhaust the memory of the process once applied. It took a key
  that the `TrustEvaluator` trusts for some credential type, whichever type was asked for. A
  credential that would nest more than 32 levels is `MALFORMED`, before it is recreated. The
  checks that need only the signed payload and the key binding now come before that step: a
  presentation with two defects may be refused for the other one.
- **The JSON of a wallet response is bounded before it is parsed**: 8 levels of nesting and 512
  structural characters, for the protected header of the encrypted response too. Within the size
  limit, a text made of brackets alone took many times its length in memory.
- **A form the servlet container cannot read is answered with a fixed 400**, and its raw value
  no longer reaches the log. The container's exception quotes it, line breaks included. A form
  over the container's own size limit, which Tomcat answered with a 413, gets the same 400.

### Security — flows that share a store

- **A flow no longer completes a transaction another flow of the same kind opened.** With two
  relying parties on one `TransactionStore`, either could verify the other's transaction under
  its own trust and status rules. The id now tells them apart, except for two flows with the same
  client id and response URI base.

### Security — what the verifier now keeps of a request with `claim_sets`

- **A request with `claim_sets` gets one combination back, not every claim that was
  satisfied.** OpenID4VP 1.0 §6.4.1 has the verifier request one combination of the claims
  listed in `claim_sets`, in order of preference, and §6.4 forbids a wallet to send
  selectively disclosable claims that were not selected by those rules. The library used to
  return the paths of every requested claim the presentation satisfied: a holder that
  disclosed the claims of two combinations had both handed to the application, though only
  the first was asked for. **It now takes the first combination, in the order of
  `claim_sets`, whose claims are all satisfied, and keeps only the claims of that
  combination.** A satisfied claim that belongs to another combination only is dropped, as
  a claim that was not requested is; the presentation is not rejected for it. When no
  combination is satisfied the result is as before (`QUERY_NOT_SATISFIED`). Without
  `claim_sets` nothing changes. The change holds for SD-JWT VC (`VerificationContext.requestedClaims`)
  and for the selection `verifier-mdoc` applies to the issuer signed elements of an mdoc,
  which share the same rule.

### Security — what the flow no longer hands out or keeps past the time to live

- **A verification that ends after its transaction has expired is answered `Expired` even when
  the store has already removed the transaction.** `handleWalletResponse` answers so when the
  expired entry is still there; with a store that had already removed it (a shared store that
  removes entries at their expiry, or the default in-memory store once the verification had
  outlasted the expiry by its minute of retention) and a slow status list or trust evaluator,
  it returned `Verified` with the claims. `awaitOutcome`
  never read them, and the starter's endpoint answers the wallet with a status and no claims, so
  what this reached is an application that reads the outcome from the value
  `handleWalletResponse` returns.
- **An outcome that a slow store returns after the expiry is answered `Expired`.** `awaitOutcome`
  read the clock before the store: a read that began in time and ended late handed out the claims
  of a transaction expired in the meantime.
- **An outcome recorded as the transaction expires is redacted at once.** If the in-memory
  store's sweep ran between the flow's reading of the clock and its write, the outcome stayed in
  an entry already swept, claims included, until the entry was removed: up to a minute and a half
  after the expiry instead of the documented 30 seconds. No read returned it.

### Changed

- **An issuer is trusted through any of its `authority_hints`, not only the first**: a superior
  that does not answer, that the fetcher refuses to ask, that does not know it or through which the
  chain does not validate gives way to the next.
- **With `offlineFallback` the online resolution comes first**, so a credential issued before its
  issuer changed superior is accepted.
- **A trust evaluation starts no fetch after `maxEvaluationTime`** and makes 12 at most, or as many
  as one walk of `maxChainLength` takes when that is more. It had no limit of its own. The default
  leaves room for three documents that each keep the library's fetcher waiting to the end of its
  default 10 seconds, on one host or on several, when the others arrive quickly; an issuer behind
  more of them, the other superiors it lists included, is refused, where it was trusted later.
- **The anchor configuration that may close a `trust_chain` is held to its shape only**: nothing in
  it is used, and checking its signature refused chains made before the anchor changed its key.
- **The entity configuration publishes `authorization_signed_response_alg`** (`ES256`), and
  `redirect_uris` for a cross-device-only relying party too, as an empty list: the production
  anchor's policy marks both essential, and without them it refused the relying party. The
  response endpoint now reads a response signed and then encrypted, which is what the first
  parameter asks a wallet for. The signature is not verified, and nothing relies on it: the
  response is bound by the key it is encrypted to, its `state` and the key binding inside it.
  Version 0.5.0 cannot read such a response. Upgrade together every node that receives
  responses, or serve the old entity configuration until the last one is upgraded: a signed
  response that reaches a node of 0.5.0 is refused and its transaction spent. The same holds for
  going back to 0.5.0: put the old entity configuration back first, and keep the upgraded nodes
  receiving responses until the new one has expired (`statementValidity`), since a wallet may hold
  it that long, and the transactions open by then have finished.

### Added

- `UnusableUrlException` and `LookupSlotsTakenException`, both `IOException`s, for the two refusals
  of `HttpDocumentFetcher` that say nothing about the server.
- `verifier-mdoc`, a new module for ISO/IEC 18013-5 mdoc verification, with Multipaz 0.103.0 as
  the one new direct dependency. `MdocCredentialVerifier` verifies a DeviceResponse with one
  document, presented over OpenID4VP, and hands over the requested elements the issuer signed and
  nothing else. `X509TrustAnchor` and `X509TrustEvaluator` are issuer trust by path validation to a
  configured list of certificates, which holds a path to the path length and the name
  constraints of the certificate it ends at. What a response may cost before its issuer is
  trusted is bounded: 8 certificates, 32 levels of CBOR, 32 labels in a COSE header or key, no
  array, map or tag as a map key. A document with a `status` is rejected, since no status is
  checked for an mdoc yet.
- `PresentationRequest` accepts a DCQL query for an mdoc (`mso_mdoc`), which it used to refuse.
  Such a query must have a `meta.doctype_value` and `claims`, each path a namespace and an
  element; `intent_to_retain: true` is refused. New: `credentialFormat()`, `expectedDocType()`,
  `forDocType(...)` and `forAgeOver(...)`, the query for a Proof of Age of the EU Age
  Verification Profile. For an mdoc `expectedVcts()` is empty, where it never was before: code
  that builds its own `VerificationContext` from a request must look at `credentialFormat()`.
  `OpenId4VpVerificationFlow.start` refuses these requests with `IllegalArgumentException`.
- `AgeVerificationFlow`, a second `VerificationFlow`, asks a wallet for a Proof of Age under the
  EU Age Verification Profile: the request travels whole in an `av://` link, unsigned, and the
  response comes back by an unencrypted `direct_post`. It serves the doctype `eu.europa.ec.av.1`
  and no other, and has no same-device return. `AgeVerificationConfiguration` sets it up.
  **`Verified` says that the document is genuine, not that the person is old enough**: the
  application reads `age_over_18`, which may be `false`. The two flows may share a
  `TransactionStore`, and each answers for its own transactions only. An application of the Spring
  starter declares it with `@Bean(defaultCandidate = false)`: as a plain bean it would take the
  place of the starter's own flow.

### Fixed

- `verify-bundle.sh` takes only artifacts of exactly the version it is given, by their whole path.
  It looked for that version anywhere in the file name, so 0.6.0-SNAPSHOT passed for 0.6.0; no
  release was affected, since the bundle task refuses a snapshot.
- The documentation, reread against the code for this release. The corrections that matter to
  whoever runs the library are in `docs/privacy-by-design.md`: the starter's log keeps the reason
  and the `detail` of a rejection past the transaction's expiry; a response encrypted to the
  optional static `responseEncryptionKey` can be read by whoever steals that key later; and no
  setting accepts a status list signed by a third party, as the document used to suggest.

### Dependencies

- **The starter moves to Spring Boot 4.1.4**, which manages Spring Framework 7.0.12 and Tomcat
  11.0.30, past the advisories published since Spring Boot 4.1.1; its Gradle constraints on
  Tomcat are gone. Those on Jackson stay, at 3.1.10: Spring Boot 4.1.4 manages 3.1.9, and
  GHSA-qfgh-52x5-cx93, in `jackson-core`, is fixed in 3.1.10. **An application that takes its
  versions from Spring Boot's dependency management has to move to 4.1.4 and raise Jackson
  itself.** The other modules contain neither Tomcat nor Jackson.

## [0.5.0] — 2026-10-16

IT-Wallet 1.4.7 as the target, and the signature algorithms and key sizes it asks for.

A minor, not a patch: the verifier refuses what 0.4.0 accepted. **An issuer, a wallet or a
federation that signs with RS256, RS384 or RS512, or with an RSA key below 3072 bits, no
longer verifies**; ES256 to ES512, and PS256 to PS512 under a key of 3072 bits or more, do.
The production IT-Wallet federation documents the tests replay are signed ES256 under P-256
keys and still verify. A subordinate statement may now carry trust marks, and the starter
raises Tomcat and Jackson past their advisories. The public API does not change; the only
public declarations added are marked `@InternalZilathApi`.

### Security — what the verifier now refuses that it accepted

- **Signatures verify only under the algorithms IT-Wallet 1.4.7 lists.** Its test ATT-004
  has whoever evaluates a signed statement accept the algorithms its Cryptographic
  Algorithms section lists as MUST or RECOMMENDED, which for a signature are ES256, ES384,
  ES512, PS256, PS384 and PS512, and reject the others. The library used to take whatever
  Nimbus verifies under a trusted key. **RS256, RS384 and RS512 signatures under an RSA key
  of 2048 bits or more were accepted and are now refused**. ES256K, EdDSA and the HMAC
  algorithms needed keys the library already skipped; they are refused by name now. `none`
  never verified and is not refused by name: an issuer JWT that declares it is `MALFORMED`,
  and a key binding JWT that declares it is `INVALID_KEY_BINDING`, after the `TrustEvaluator`
  has been asked. The rule holds for every signature the library checks: the issuer
  JWT and the key binding JWT of a presentation (`INVALID_ISSUER_SIGNATURE` and
  `INVALID_KEY_BINDING`, the `detail` saying that the algorithm is not accepted), the status
  list token (`UNKNOWN`, as for any token that does not verify), and every entity statement
  of a trust chain, the anchor's configuration included (the evaluator's reason says the
  same). The two algorithms of a presentation are read before the `TrustEvaluator` is asked,
  which can mean a federation fetch: a credential signed with an unlisted algorithm costs
  none, and is reported by these reasons even when its issuer is not trusted. The `alg` is
  not put in a `detail`: it is read from the credential. **An issuer, a wallet or a
  federation that signs with RS256 no longer verifies**; PS256 is the RSA choice the profile
  lists. ESP256, ESP384 and ESP512 are in the list as COSE algorithms, and the library has
  no COSE path.
- **RSA keys below 3072 bits verify nothing.** The floor was 2048 bits, RFC 7518 §3.3's.
  Test ATT-006 of IT-Wallet 1.4.7 asks that keys provide at least 128 bits of security
  strength as NIST SP 800-57 Part 1 defines it, and for RSA that is a modulus of 3072 bits
  (Table 2: 2048 bits give 112). **A 2048-bit RSA key is now skipped**, as a key of an
  unknown type is, for issuer, holder, status list and federation signatures alike. The
  curves are as they were: P-256, P-384 and P-521 give 128, 192 and 256 bits, and no
  algorithm of the list reaches another one. An issuer, a wallet or a federation with
  2048-bit RSA keys no longer verifies; a 3072-bit key signing PS256 does.

### Security — what the trust evaluator now accepts that it refused

- **A subordinate statement may carry `trust_marks`.** Since 0.4.0 the chain check refused a
  subordinate statement carrying any of the claims OpenID Federation 1.0 §3.2 reserves to
  entity configurations, `trust_marks` among them. IT-Wallet 1.4.6, like 1.4.7, lets a
  subordinate statement carry the trust marks its issuer gives the subject, so a chain that
  used what the profile allows was untrusted. **This changes what a verifier accepts**:
  `trust_marks` is accepted there and ignored, as no trust mark in a chain is read, while
  `authority_hints`, `trust_anchor_hints`, `trust_mark_issuers` and `trust_mark_owners` are
  still refused. The eight subordinate statements of the production trust anchor
  `ta.wallet.ipzs.it`, as served on 2026-09-29, carry no `trust_marks`.

### Changed

- **The demo checks revocation.** Its example `StatusChecker` answered `UNKNOWN`, and so
  rejected every credential that carries a status reference; its comment said the
  conformance tool's PID carries none, and the PID of tool 1.2.1 does. The demo now declares
  a `StatusListFetcher`, on which the starter builds its `OAuthStatusListChecker`. The
  fetcher reaches the destinations of the demo's federation fetcher: under
  `ZILATH_INSECURE_TLS`, loopback addresses only, by any name that resolves to them alone.
  The tool's PID points at a status list under `credential-issuer.wct.example.org`, the
  name its README maps to 127.0.0.1; without that hosts entry a PID that passed the trust
  check is rejected with `STATUS_CHECK_FAILED`. The PID of tool 1.2.1 does not pass it: its
  trust chain puts `authority_hints` in a subordinate statement
  (pagopa/wallet-conformance-test#238), so it is rejected `UNTRUSTED_ISSUER` first. The
  library is unchanged.
- **The target specification is IT-Wallet 1.4.7 LTS** (released 2026-09-22), up from 1.4.6.
  The relying party flow requirements are the same in both, and so are the rule texts the
  comments quote as 1.4.6; in a relying party's own federation metadata, `organization_uri`
  may now stand in for `homepage_uri`, which the library publishes and which stays valid.
  The breaking changes of 1.4.7, in PAR (`typ`, `scope`) and in the federation entity type
  `wallet_solution`, renamed `openid_wallet_provider`, are on the issuer and wallet provider
  side, which the library does not read. What 1.4.7 adds for a relying party, an Identity
  Matching section for the PID and the IT-Wallet ID, is the application's to do. The changes
  that reach the verifier are the tests ATT-004 and ATT-006, under Security.

### Build

- CI caches through setup-gradle's MIT-licensed `basic` provider: since v6 its default is a
  proprietary component under Gradle's own terms of use.

### Dependencies

- **The starter raises Tomcat to 11.0.27 and Jackson 3 to 3.1.7.** Spring Boot 4.1.1, still
  the latest release, manages Tomcat 11.0.24 and Jackson 3.1.5. The Tomcat advisories are the
  three of the 0.4.0 entry below, fixed in 11.0.25 (GHSA-9xv2-5v5q-p794, GHSA-gcx9-497g-6cp6
  and GHSA-h3x4-894j-xpx5, aliases of CVE-2026-65905, CVE-2026-65182 and CVE-2026-68525).
  Since then Jackson 3.1.5 has had its own: GHSA-cxp5-3px4-pw24, GHSA-gx83-3vf8-gh7j,
  GHSA-q4xh-88c3-wmh7, GHSA-wjgm-6hv5-3cvf and GHSA-wv8q-qhhj-9h54 in `jackson-databind`, and
  GHSA-7hhh-6rmp-j9qf and GHSA-p6pp-m3f8-5c89 in `jackson-core`, fixed in 3.1.6 and 3.1.7.
  `verifier-spring-boot-starter` now declares Gradle constraints on `tomcat-embed-core`,
  `tomcat-embed-el`, `tomcat-embed-websocket`, `jackson-databind` and `jackson-core`, so a
  Gradle build that resolves the starter, the demo included, runs with 11.0.27 and 3.1.7; a
  Maven build does not read Gradle constraints. The three library modules (`verifier-core`,
  `verifier-openid4vp`, `verifier-trust-itwallet`) contain neither Tomcat nor Jackson. **An
  application built with Spring Boot's dependency management takes these versions from its
  own Spring Boot BOM, not from the starter, so it has to raise them itself** until a Spring
  Boot release does. For Tomcat, as 0.4.0 noted, the library, the starter and the demo use
  none of the affected features; whether the Jackson advisories can be reached through Zilath
  has not been analysed.

## [0.4.0] — 2026-09-28

The fixes of the fourth internal review (2026-09-04 to 2026-09-24), and HTTP fetchers of the
library's own for the network boundary it used to leave to each application.

**0.3.0 verifies no genuine disability card of the production IT-Wallet issuer**: the
anchor's `metadata_policy` was applied to entity types the issuer is not, and status list
tokens in the form IT-Wallet 1.4.6 gives them, without `iss`, were refused. In 0.4.0 the
production federation as served on 2026-09-24, untouched, is trusted for that issuer's real
signing key and for the card's type; and a card shaped as IT-Wallet 1.4.6 writes it, with a
status list, verifies against those documents from one end to the other, re-signed under
substitute keys since the real ones are not ours. But the production issuer advertises
status assertion and attestation endpoints, not a status list, and a card whose status
carries only an assertion or an attestation is still rejected, now saying why: no card IPZS
actually issued has been through the library.

A minor, not a patch: many items change what a verifier accepts or rejects, and the API
moves with them. **Breaking** lists the flow and starter API; in `verifier-core` and
`verifier-trust-itwallet`, `TrustAnchorConfig` now requires a unique `kid` on every key, and
`VerificationContext` and `TrustDecision.Trusted` gain parameters with defaults,
source-compatible but not binary-compatible. The demo binds each transaction to the browser
that started it, and the README gains a guide for Spring Security, tested by the starter.

### Security — what the verifier now accepts that it refused

- **Status list tokens without `iss` are believed.** Neither draft-ietf-oauth-status-list
  nor IT-Wallet 1.4.6 requires `iss`, and the IT-Wallet example has none; every credential
  whose issuer followed it ended `STATUS_CHECK_FAILED`. The signature under the issuer's own
  keys binds the token to it; an `iss` that is present must still name the credential's
  issuer.
- **Credentials whose `_sd_alg` is `sha-384` or `sha-512` verify.** The key binding's
  `sd_hash` was recomputed in SHA-256 whatever `_sd_alg` said, on top of the EUDI library's
  own, correct check; the recomputation is gone.
- **`typ` values compare as RFC 7515 §4.1.9 says**: case-insensitively, with `application/`
  implied — `application/statuslist+jwt`, `DC+SD-JWT`, `application/kb+jwt` are the types
  they name. A different type, or one with parameters, is still refused.

### Security — what the verifier now refuses that it accepted

- **Weak keys verify nothing.** RSA keys below 2048 bits (RFC 7518 §3.3) and EC keys on any
  curve but P-256, P-384 and P-521 are skipped, for issuer, holder, status list and
  federation signatures alike: Nimbus enforces a minimum only when generating a key.
- **The status list URI is held to the URL rule** SECURITY.md already claimed for it: https
  with a hostname, no userinfo, no IP literals except loopback, plain http only to the
  loopback names, for local development. A credential pointing anywhere else is
  `STATUS_CHECK_FAILED` before the status checker is called.
- **`Verified` means the query was answered.** With `VerificationContext.requestedClaims`, a
  presentation that does not disclose what was asked is `QUERY_NOT_SATISFIED` (OpenID4VP 1.0
  §6.3, §6.4.1, §7 claims path pointers); before, one disclosing nothing at all was
  verified.
- **Selective disclosure cannot hide the envelope.** A disclosure for `iss`, `nbf`, `exp`,
  `cnf`, `vct`, `vct#integrity`, `status` or `_sd_alg` is `MALFORMED` (SD-JWT VC §3.2.2.2):
  a `status` behind a disclosure used to skip revocation, an `exp` behind one never expired.
  Disclosures naming `_sd`, `...` or a non-string claim are `DISCLOSURE_TAMPERED` (RFC 9901
  §4.2.1).
- **A credential needs an `exp`**, and a plausible one: absent, in milliseconds, negative or
  more than fifty years ahead is `MALFORMED`. IT-Wallet 1.4.6 makes `exp` mandatory. Every
  date the verifier checks is read as a number and range-checked, since Nimbus's conversion
  to `Date` overflowed silently: an `iat` of 18446745861275152 passed the freshness window.
- **A key binding names exactly one audience**, ours. A list with another verifier beside us
  is `AUDIENCE_MISMATCH`; a one-element array naming us is accepted as the string.
- **A presentation is bounded before it is parsed** (`PresentationLimits`: 1 MiB, 256
  disclosures, nesting depth 32). Twelve megabytes of decoys used to verify, and a deeply
  nested disclosure under a trusted issuer's digest exhausted the heap.
- **An issuer is trusted for the types its trust decision names.** `TrustDecision.Trusted`
  gains `credentialTypes`; a credential whose `vct` is outside a non-null set is
  `UNTRUSTED_ISSUER`. Null restricts nothing, for pinned-key evaluators.

### Security — the trust chain (`verifier-trust-itwallet`)

- **The production IT-Wallet chain is trusted.** The anchor serves every subordinate one
  `metadata_policy` for five entity types, and it was applied to every type it named: the
  disability card issuer, which is no wallet provider, failed on `wallet_provider.jwks`
  "essential but absent", and no genuine card of it could verify. A policy, and a
  superior's statement metadata, now apply only to the entity types the leaf publishes
  (OpenID Federation §6.1.1, §3.1.1); policies are still validated for every type.
- **An issuer is trusted only for the credential types it lists**: the `vct` of every SD-JWT
  entry of its *resolved* `credential_configurations_supported`, so a superior's metadata or
  policy restricts them (IT-Wallet 1.4.6 §6.12.1). Any member, in any role, could publish
  signing keys and issue a disability card. A member that declares a type in its own
  configuration still can: trust marks, which would bind the role from above, are not
  checked.
- **Subordinate statements' `constraints` are enforced**: `max_path_length`,
  `naming_constraints` (excluded wins), `allowed_entity_types` (§6.2).
- **A trust chain has the shape §4 gives it.** Every statement after the leaf is a
  subordinate statement, the leaf's superior is one of its `authority_hints`, and
  `metadata_policy`, `metadata_policy_crit` or `constraints` in the leaf's configuration, or
  in an anchor's closing a provided chain, make the chain malformed (in a superior's
  configuration fetched online they are ignored, never applied). `[leaf, leaf, statement]`
  used to make the leaf its own superior. No
  entity appears twice in a chain (§17.1), and the online walk skips an authority hint it
  has already visited: a leaf that vouched for an entity of its own making, which vouched
  back, dropped the metadata the anchor's statement imposes. The leaf's configuration must
  verify with a key of its own `jwks` as well as with the one its superior attests, and the
  claims reserved to one kind of statement (`authority_hints`, `trust_marks` and the like
  for entity configurations, `source_endpoint` for subordinate statements) make the other
  kind malformed, a superior's configuration fetched online excepted.
- **Each statement is verified only with the key its `kid` names**, and every attested key
  needs a unique `kid`.
- **`crit` fails the chain**, the library understanding no extension, and an operator named
  in `metadata_policy_crit` must be one the library implements.
- **The anchor's own configuration is verified before its fetch endpoint is used.**
- **A credential without `iss` is untrusted on the offline path too.**
- **A provided `trust_chain` is refreshed online**: its shape and anchor are checked, then
  the chain is resolved again and the fresh documents decide, so a statement the superior
  has withdrawn is a revocation. With `offlineFallback = true` the chain is refreshed along
  its own path one statement at a time, and only a document that cannot be fetched at all
  is taken from the header: the superiors are asked even when the leaf's own configuration
  cannot be fetched, so a withdrawn statement is missed only while the superior that
  withdrew it is unreachable. Subordinate statements valid for more than 24 hours are
  refused (`maxStatementLifetime`, IT-Wallet §6.11.1): that bounds how long a withdrawn
  statement can be replayed.
- A `null` metadata parameter, an array operator on a parameter that is not an array (`scope`,
  a space-separated list, counts as one, §6.1.3.1.8), and an `add` outside `subset_of` are
  policy errors, as the specification says.
- Every `Untrusted.reason` is a fixed phrase: none repeats an identifier or a name read
  from a document or a credential before any signature was checked.

### Security — what the trust evaluator now accepts that it refused

- An operator of `metadata_policy` the library does not implement is ignored unless it is
  critical (§6.1.3.2): the IT-Wallet 1.4.6 §6.9 example statement used to fail the chain.
- An entity statement `typ` in the long form, `application/entity-statement+jwt`.
- The anchor's own entity configuration closing a provided `trust_chain` (OID-FED §4) no
  longer counts towards `maxChainLength`, as it does not online: a leaf under two
  intermediates whose chain carried it was refused.

### Security — the flow and the starter (`verifier-openid4vp`, `verifier-spring-boot-starter`)

- **An outcome is read with a poll token, never with the transaction id.** The id is public
  by construction: it is in the QR code, in `state` and in the response URI. Anyone who saw
  a venue's screen could read the verified claims, and whoever started a same-device
  transaction and sent its link to someone else read that person's outcome once they came
  back (OpenID4VP 1.0 §14.2). `start()` returns a `PollToken` that travels nowhere a wallet
  or a bystander sees, the store keeps only its hash, and a wrong token reads `Unknown`, as a
  transaction that does not exist would. In same-device mode `consumeResponseCode` hands a
  fresh token to the user agent that came back with the code, and only that one reads.
- **Each response is encrypted to a key of its own transaction.** One long-lived key served
  every request object, so a response captured past a TLS terminator became readable the day
  that key leaked. Each transaction now publishes a P-256 key of its own, whose private half
  leaves the store with the response or when the transaction expires; a JWE `kid`, when there
  is one, must name it or the static key. A static key is only a fallback, and only when
  configured.
- **The same-device return ticket goes only to the call that recorded the outcome.** A second
  post of the same `access_denied` a cancelling wallet sends used to receive the same
  `response_code`, and anyone holding the id could burn it before the user's browser came
  back. It no longer depends on the store keeping the outcome bit for bit, nor on reading
  back through a replica. A rejected presentation gets no ticket: the page that started it
  reads pending, then expired.
- **Expiry is the flow's.** A transaction carries one `expiresAt`; every call checks it
  first and redacts an expired entry in place, and a verification that finishes after it is
  not recorded, so no outcome with claims is read past the time to live, whatever the store
  keeps: a verified outcome reads `Expired` from then on, a rejection keeps its reason
  without its detail, a wallet error its code without its description. In 0.3.0 a recorded
  outcome survived expiry. The in-memory store redacts an entry at its expiry and removes it
  a minute later, sweeping itself in the background by due time; it holds at most 10,000
  transactions (`TooManyTransactionsException` beyond) and is closed with the flow.
- **A `vp_token` carries exactly one presentation**, under the query's id and no other key,
  as a JSON string; the bare string of pre-1.0 wallets only under `ArfBaselineProfile`. A
  request is read at construction: a DCQL query the library cannot evaluate is refused when
  the request is built instead of failing every response — one asking for more than one
  credential, one without `meta.vct_values` (which used to switch the credential type check
  off), a format other than `dc+sd-jwt` or the pre-1.0 `vc+sd-jwt`, `trusted_authorities`,
  or `require_cryptographic_holder_binding: false`. Its `claims` reach the verifier as
  `requestedClaims`.
- **What a wallet sends is bounded before it is kept or decoded**: the response (1 MiB,
  `maxWalletResponseLength`), its `error` (a token of 64 characters at most) and
  `error_description` (256 characters, printable ASCII). A `Transaction`, and a
  `DirectPostBody` (the wallet's POST), print neither secrets nor claims. A rejection's
  detail reaches the starter's log bounded, on one line. The time to live is capped at one
  hour.
- **The relying party's keys serve one purpose each**, under a `kid` of their own.
- **The entity configuration does not meet the whole of the production anchor's policy for
  verifiers** (this entry used to say that it did). It publishes `redirect_uris` (the
  same-device callback, when there is one), `vp_formats` and
  `authorization_encrypted_response_enc` alongside their current names, and `contacts`, now
  required. One parameter the policy marks essential, `authorization_signed_response_alg`,
  is left out on purpose: it would ask wallets to sign the response inside the JWE, a form
  this release's flow does not read. A cross-device-only relying party, which has no redirect,
  leaves out `redirect_uris` too, so it cannot satisfy that policy. The `trust_chain` of a request
  object is never sent expired, and can come from a `TrustChainSource`.
- **The starter** answers the wallet with the statuses IT-Wallet 1.4.6 §12.2.1.6.1
  tabulates, 403, 400 or 500, with a fixed description instead of the rejection reason; serves
  both endpoints with `Cache-Control: no-store` and whatever the wallet puts in `Accept`;
  serves the request object by POST too, with the wallet's `wallet_nonce` in it, and answers
  400 JSON for one that is not available, instead of a bare 404; configures an
  `openid_federation:` relying party (`zilath.openid4vp.federation.*`, and the entity
  configuration at `/.well-known/openid-federation`) and checks an `x509_hash:` client id
  against its certificate at startup; and uses the application's `TransactionStore`,
  `WalletProfile` and `TrustChainSource` beans when there are any.

### Breaking — the flow and starter API

- `awaitOutcome(txId)` is `awaitOutcome(txId, pollToken)`; `StartedTransaction` carries the
  `PollToken`; `consumeResponseCode` returns the reading token (`PollToken?`) instead of a
  `Boolean`.
- `handleWalletResponse` returns `HandledResponse(outcome, redirectUri)`;
  `sameDeviceRedirectFor` is gone.
- `Transaction` gains `expiresAt`, `pollTokenHash` and the transaction's key, and keeps
  `responseCodeHash` instead of `responseCode`: the same-device return code is stored only
  as a hash, so a store and its backups cannot redeem it; `isExpired(now, ttl)` is
  `isExpired(now)`. `InMemoryTransactionStore(clock, ttl)` is
  `InMemoryTransactionStore(clock, maxTransactions)`; the store and the flow are
  `AutoCloseable`. Custom stores: the six properties the flow relies on are in the
  `TransactionStore` KDoc; `TransactionStoreContractTest` checks the first five (not
  retention). It is in the repository's test fixtures of `verifier-openid4vp`, not published
  to Maven Central.
- `RpKeys.responseEncryptionKey` is optional; `RpFederationConfig.contacts` is required;
  `WalletProfile`'s methods take the transaction's key. An `x509_hash:` client id without a
  matching `x5c` fails at construction.
- `PresentationRequest` throws for a DCQL query it cannot evaluate, including one without
  `meta.vct_values`, which 0.3.0 accepted and verified with no type check.
- The starter's HTTP answers change as described above, and its
  `response-encryption-key-jwk` property is optional (best left empty).
- `VerificationReceipts.issue(txId, request, verified)` is `issue(txId, request, outcome)`,
  with a `ReceiptOutcome`: `VERIFIED_ENTITLED`, `VERIFIED_NOT_ENTITLED` or `REJECTED`. The
  receipt's `entitled` is the caller's verdict on the disclosed claims, to be stated once its
  policy has run; it was a copy of `outcome`, so a card that verified without the
  entitlement was signed as one that had it.

### Changed

- **`Verified.claims` is an allowlist.** Without a request: the claims the holder disclosed
  (a disclosed member of a plaintext object keeps its container, not its plaintext
  siblings), plus `iss` and `vct`. With a request: the requested claims that are present,
  plus `iss` and `vct`. **Issuer plaintext nobody asked for — `issuing_authority`,
  `issuing_country`, `verification`, `vct#integrity` on the disability card — is no longer
  returned: request it to receive it.** The envelope blocklist of 0.3.0 stays as a second
  filter, and the known limit it came with is gone.
- Status list values are reported as what they are: `0x02` is `CredentialStatus.SUSPENDED`
  (`RejectionReason.SUSPENDED`), any other non-zero value `APPLICATION_SPECIFIC`
  (`STATUS_NOT_VALID`), IT-Wallet's UPDATE and ATTRIBUTE_UPDATE among them. All of them still
  deny; only `0x01` is `REVOKED`.
- The status list's inflation cap is a constructor parameter, `maxInflatedBytes`, 16 MiB by
  default (134 million entries at `bits` 1, 16.7 million at `bits` 8). It was 1 MiB, a
  little over a million entries at `bits` 8. A token too long for any list under the cap is
  refused before it is parsed.
- A credential carrying only `status_assertion` or `status_attestation` is still rejected —
  only Token Status List is evaluated — but with its own detail, "status mechanism not
  supported".
- An issuer JWT header over Nimbus's 20,000-character limit is rejected with its own detail,
  "issuer JWT header exceeds the parser limit". The production disability card issuer's
  entity configuration alone is 39,668 characters: a credential of that issuer embedding its
  `trust_chain` in the header cannot be verified with Nimbus 10.3.
- The `detail` of an `UNTRUSTED_ISSUER` rejection, the one detail a `TrustEvaluator` writes,
  is cut to 200 characters with control characters and line separators replaced.
- Exceptions the EUDI library throws while rebuilding claims (`_sd` not an array, a
  disclosure colliding with a plaintext claim) no longer escape `verify()`: they are
  `DISCLOSURE_TAMPERED`.
- A request object whose query asks for the pre-1.0 `vc+sd-jwt` lists that format in its
  `client_metadata.vp_formats_supported` beside `dc+sd-jwt`, with the same algorithms: it
  asked for a format its own metadata said the verifier did not support.

### Added

- `FederationTrustEvaluator` takes `offlineFallback` (false) and `maxStatementLifetime`
  (24 hours); `FederationDocumentNotFoundException` is what a `FederationFetcher` throws for
  a document the server says does not exist, so that a withdrawn statement is told apart
  from an outage. **`TrustAnchorConfig` now requires a unique `kid` on every key**: copy the
  anchor's `jwks` as published.
- `RequestedClaims`, `RequestedClaim`, `ClaimPathSegment`, and
  `VerificationContext.requestedClaims`; `PresentationLimits` and
  `VerificationContext.presentationLimits`. Both are new constructor parameters with
  defaults: source-compatible, not binary-compatible.
- The production IT-Wallet federation documents, as served on 2026-09-24, in the test
  fixtures, with their provenance: the tests replay them with a fixed clock, and a card
  shaped as IT-Wallet 1.4.6 writes it is verified against them from one end to the other.
- `RpFederationConfig.trustMarks` (`RpTrustMark`) and `trustMarkSource` (`TrustMarkSource`),
  and in the starter `zilath.openid4vp.federation.trust-marks` or a `TrustMarkSource` bean:
  the trust marks the federation issued to the relying party, published as `trust_marks` in
  its entity configuration, as IT-Wallet 1.4.6 onboarding asks (phase 4). Each must have the
  shape a wallet checks — typed `trust-mark+jwt`, with `kid`, `iss`, its own type, the
  relying party as `sub`, `iat` and `exp` — and stops being published when it expires; the
  signature is the wallet's to verify.
- The starter builds an `OAuthStatusListChecker` when the application declares a
  `StatusListFetcher` and no `StatusChecker`. Before, it built no checker at all, and the
  only examples in the repository answered VALID to everything, which switches revocation
  off.
- **`HttpDocumentFetcher`** (`verifier-core`, a `StatusListFetcher`) and
  **`HttpFederationFetcher`** (`verifier-trust-itwallet`, a `FederationFetcher`), over the
  JDK's sockets and TLS, with no new dependency: the network boundary the fetcher contracts
  left to the application. The host must resolve only to addresses `destinations` admits —
  globally routable ones by default, so that a single private, loopback, link-local or
  otherwise special-purpose one and nothing is sent; `PUBLIC_AND_LOOPBACK` for local
  development, `LOOPBACK` for a federation entirely on this machine — and the connection
  goes to one of those addresses and to no other: the name is resolved once, and DNS
  rebinding has nothing to change. TLS is opened for the name, and the certificate verified
  against it. The request is one HTTP/1.1 GET of at most 8 KiB: no redirect is followed, a
  response it would have to guess how to read is refused, and connect time (5 s), the whole
  fetch with its name lookup (10 s) and response size (1 MiB, refused as it arrives) are
  bounded, as are the name lookups one fetcher runs at once (16), since a lookup outlives
  the fetch that gave up on it. A 404 or 410 is `DocumentNotFoundException`, and through
  `HttpFederationFetcher` `FederationDocumentNotFoundException`, which now takes a `cause`.
  The JVM's proxy settings are not used: a deployment that must go through a proxy needs a
  fetcher of its own (SECURITY.md boundary 1). Until now every application wrote its own
  fetcher, and the only HTTP one in the repository, the demo's, refused no private address
  and read a whole body before measuring it. The demo now uses `HttpFederationFetcher`: it
  reaches this machine only when its anchor is on it, and with trust-all TLS nothing else.

### Build

- The EUDI SD-JWT library's ktor HTTP client stack, 27 `io.ktor` modules Zilath never runs,
  is excluded from every published module and from the POMs; a check task fails the build
  if it comes back.
- CI actions are pinned by commit SHA, and a step refuses any that is not; Dependabot
  proposes updates for them. Not for the Gradle dependencies: it cannot regenerate the
  verification metadata below, so every pull request it opened would fail the build.
- The Gradle wrapper verifies the distribution's SHA-256.
- Every dependency and plugin is checked against the SHA-256 recorded in
  `gradle/verification-metadata.xml`: a changed or unknown artifact fails the build. The
  plugin repository is declared explicitly in `settings.gradle.kts`.

### Dependencies

- **Tomcat 11.0.24**, which Spring Boot 4.1.1 — the latest 4.1 release on 2026-09-28 —
  brings with `spring-boot-starter-web`, has three critical advisories, fixed in 11.0.25: a
  replay in its DIGEST authenticator (CVE-2026-65905), security constraints bypassed by the
  order they are declared in (CVE-2026-65182), and a bypass in its FORM authentication
  (CVE-2026-68525). The library, the starter and the demo use none of these. An application
  that does should override the Tomcat version its Spring Boot manages, to 11.0.25 or later,
  until a Spring Boot release ships one. No other artifact of the starter's runtime
  classpath has an advisory in OSV on that date.

## [0.3.0] — 2026-09-02

A minor, not a patch: the first item below **removes claims that 0.2.0 returned**, and this
project's rule is that the API may move between minor versions until 1.0.0. A `0.2.1` would
have promised that nothing breaks.

### Security

Findings of the third internal review (2026-09-02). Each changes what a consumer receives or
what the library is willing to reach for:

- **The issuer envelope no longer reaches the application.** `Verified.claims` carried
  `iat`, `exp` and `nbf` alongside the disclosed claims — stable per credential, and so a
  handle for linking two verifications of the same person across venues and months. The
  registered envelope claims (`cnf`, `status`, `sub`, `aud`, `exp`, `nbf`, `iat`, `jti`,
  `_sd_alg`) are now stripped; `iss` and `vct` are kept because they are identical for every
  holder of a credential type. **Code that read `iat` or `exp` from the claims will find them
  gone.** This is a blocklist: a claim an issuer places in the credential unprotected, under
  a name of its own, is still passed through — see the known limits in
  `docs/privacy-by-design.md`.
- **Numeric hosts are refused in the trust-chain walk.** `https://2130706433/…` passed the
  IP-literal check as a hostname and resolves to 127.0.0.1 on the JVM; `2851995650` lands in
  the link-local range. Any host made only of digits and dots is refused — no valid hostname
  has that shape.
- **Rejection details are fixed phrases.** The EUDI library's exception message is no longer
  passed through as `detail`: its disclosure errors carry the disclosures themselves, and the
  guarantee that `detail` holds no claim value has to hold by construction.
- A status list `idx` that does not fit an `Int` is malformed rather than silently truncated.

### Changed

- `RelyingPartyConfiguration` refuses a non-positive `transactionTimeToLive`.
- The request object and the federation entity configuration advertise the same SD-JWT
  algorithms (`ES256`, `ES384`, `ES512`); they used to disagree.

## [0.2.0] — 2026-09-01

First release published to Maven Central, under the name Zilath.

### Added

- **Same-device flow**: `FlowMode.SAME_DEVICE`, wallet acknowledgement carrying a
  `redirect_uri` with a single-use `response_code`, and `consumeResponseCode` for the
  return leg — including on wallet cancellation.
- **RP entity configuration**: the relying party publishes its own OpenID Federation entity
  configuration at `/.well-known/openid-federation`, and the request object carries the RP
  `trust_chain` header when the federation provides one.
- **`metadata_policy` support** (OpenID Federation §6.1): `value`, `add`, `default`,
  `one_of`, `subset_of`, `superset_of` and `essential`, merged anchor-first. Credential
  signing keys now come from the *resolved* metadata, so a superior can restrict what a
  leaf advertises.
- `ArfBaselineProfile` alongside `ItWalletProfile`, targeting EUDI wallets outside Italy.
- Signed verification receipts (`VerificationReceipts`).
- `CLA.md`, `CONTRIBUTING.md` and `SECURITY.md`.

### Security

Findings from an adversarial audit (2026-08-29) and a targeted cryptography and trust-chain
review (2026-08-30). Every item below could change a verification outcome:

- **Status list tokens were parsed but not verified.** The revocation check accepted any
  document served at the status URI, so whoever could answer that URL could make a revoked
  credential look valid. The token is now validated per draft-ietf-oauth-status-list §8.3:
  `typ`, signature against keys already trusted for the credential's issuer, `iss`, `sub`
  against the referenced URI, `exp`, and a required `iat` with a freshness window. Third-party
  status issuers are refused. Inflation is capped at 1 MiB and negative indices are rejected.
- **SSRF in the online trust-chain walk.** `federation_fetch_endpoint`, taken from a
  not-yet-verified superior, reached the injected fetcher unchecked. Every fetched URL now
  passes the same shape rules — https with a hostname, no userinfo, no IP literals except
  loopback — and `sub` is appended correctly to an endpoint that already carries a query.
- **Credential type was not checked.** A wallet could answer a request for one credential
  with a different one from the same trusted issuer. `VerificationContext.expectedVcts`,
  derived from the DCQL query, now makes "verified" mean "verified what you asked for".
- **`cnf` and `status` are stripped from the returned claims.** Both are stable per
  credential and would have let anything downstream link two verifications of the same
  person.
- **Response JWE confined** to the advertised `ECDH-ES` + AES-GCM, with compression refused.
- **Clock tolerance** of one minute on credential `exp`/`nbf`, matching the status list and
  trust chain checks.
- Transaction outcomes no longer leak through the same-device acknowledgement to a caller
  who did not produce them, and wallet-supplied error strings are bounded and stripped
  before reaching a log.

### Changed

- **Renamed to Zilath.** Group id is now `dev.zilath`, packages `dev.zilath.verifier.*`.
  Code written against `0.1.0` needs its imports updated.
- Target specification is IT-Wallet **v1.4.6 LTS**.
- `StatusChecker.check` takes a `StatusIssuerTrust` argument: a status answer is only worth
  the signature on it, so the checker needs to know which keys the issuer was trusted with.

### Removed

- **`gate-check`**, the self-hosted door tool. The operator established the outcome
  elsewhere — on the INPS service — and then recorded it here, so the signed receipt
  attested that somebody had entered a verdict, not that a check had taken place; and the
  module never called the library it shipped alongside. What it stood for, a receipt in
  place of a retained document, lives in `VerificationReceipts`, where the outcome comes
  from a verification the software performed. The code remains in the git history.

## [0.1.0] — 2026-08-24

First working version, released under the project's earlier name.

- SD-JWT VC verification: issuer signature, selective disclosure, key binding
  (audience, nonce, `iat` window, `sd_hash`), temporal validity, revocation.
- OpenID4VP cross-device flow, IT-Wallet profile: signed request object with DCQL,
  encrypted `direct_post.jwt` response, single-use nonce consumed atomically, TTL.
- OpenID Federation trust: provided `trust_chain` header or online resolution through
  `authority_hints`, validated top-down from out-of-band anchor keys.
- Spring Boot starter with the two wallet-facing endpoints; the core stays framework-free.
- Demo checkout application.
- The PagoPA conformance tool completes the cross-device happy flow against the library.
