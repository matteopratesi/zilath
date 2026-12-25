# Zilath

[![build](https://github.com/matteopratesi/zilath/actions/workflows/build.yml/badge.svg)](https://github.com/matteopratesi/zilath/actions/workflows/build.yml)

A Kotlin/JVM library that lets any JVM application act as an **OpenID4VP relying party**
for European digital identity wallets: request a credential from the user's wallet
(cross-device QR or same-device link), receive and cryptographically verify it
(SD-JWT VC), and get back a minimal yes/no outcome — **without ever storing the
credential**. The presented document is never kept. The claims a verification hands over
wait in the transaction store for the application to read them: no read returns them past
the transaction's time to live (five minutes by default), and the default store drops them
within half a minute of it. The signed receipt a venue may keep carries no claim value
([docs/privacy-by-design.md](docs/privacy-by-design.md), §3).

Wallet behavior is a pluggable **profile**: the Italian **IT-Wallet** profile is the
default and the most complete (signed JAR, encrypted `direct_post.jwt`, OpenID
Federation trust), and an **ARF baseline** profile targets EUDI wallets in any member
state. A flow of its own asks for a **Proof of Age** under the EU Age Verification
Profile ([below](#age-verification)). The European Disability Card — the launch use case —
is itself an EU instrument (Directive (EU) 2024/2841, mutual recognition from June 2028).

Born for accessibility rights: letting a person with a disability prove an entitlement
(companion ticket, priority access) online without ever sending health documents to anyone.

> *Zilath* was the chief magistrate of an Etruscan city: the office that ascertained a
> claim and made it binding. That is the whole job of this library — it verifies what a
> public authority has already attested. It never issues a credential, and it never
> decides who qualifies.
>
> Status: pre-alpha, and the API is not frozen yet. The cross-device flow completed end to
> end against the official PagoPA conformance tool 1.2.1 in the runs of
> [docs/conformance](docs/conformance/). Since 0.4.0 the library refuses the PID that
> release of the tool mocks, as `UNTRUSTED_ISSUER`: its trust chain puts `authority_hints`
> in a subordinate statement (pagopa/wallet-conformance-test#238).
> Target spec: IT-Wallet v1.4.7 — see [docs/spec-version.md](docs/spec-version.md).
>
> **0.3.0 cannot verify a genuine European Disability Card in the production IT-Wallet
> configuration.** Since 0.4.0, in tests, the production federation's documents as served,
> untouched, are trusted for the issuer's real key, and a card shaped as IT-Wallet 1.4.6
> writes it verifies against the same documents re-signed under test keys, the real ones
> not being ours. No card actually issued has been through it. What those tests show and
> what they do not: [SECURITY.md](SECURITY.md#production-readiness).
>
> What this library does with the data it touches, what it keeps and what it cannot
> promise: [docs/privacy-by-design.md](docs/privacy-by-design.md).

## Modules

| Module | Purpose |
|---|---|
| `verifier-core` | Pure JVM credential verification (SD-JWT VC). No framework; network I/O only through the fetcher you inject. |
| `verifier-openid4vp` | Relying-party flows: transactions, request JWT, `direct_post`, replay protection. One for SD-JWT VC credentials, one for the EU Age Verification Profile. |
| `verifier-mdoc` | Verification of ISO/IEC 18013-5 mdocs, on Multipaz, and X.509 issuer trust. Only age verification needs it. |
| `verifier-trust-itwallet` | OpenID Federation trust chain evaluation, `metadata_policy`. |
| `verifier-spring-boot-starter` | Spring Boot auto-configuration and endpoints. |
| `demo-checkout` | Demo app: fake event checkout unlocking a companion ticket. |

## Using it

Published to Maven Central as `dev.zilath`. Take `verifier-spring-boot-starter` for a Spring
Boot application — it brings `verifier-openid4vp` and `verifier-core` with it — and
`verifier-trust-itwallet` beside it for OpenID Federation trust (`FederationTrustEvaluator`,
`HttpFederationFetcher`), which the starter does not bring; or `verifier-core` alone to
verify credentials with no framework, and no network I/O beyond the fetcher you give it.
With the core alone, freshness and single use are yours: mint a random nonce for each request,
accept it once, and pass `expectedVcts` and `requestedClaims`; or use a flow.
[Age verification](#age-verification) needs `verifier-mdoc` as well.

```kotlin
dependencies {
    implementation("dev.zilath:verifier-spring-boot-starter:0.7.0")
    implementation("dev.zilath:verifier-trust-itwallet:0.7.0")
}
```

This README, `SECURITY.md` and `docs/` describe the `main` branch: what the release above does not
have yet, if anything, is under `[Unreleased]` in the [changelog](CHANGELOG.md).

Artifacts are signed with key
[`6A20 7A58 428B C47B A9AC 0029 392A BDC1 40E3 041A`](https://keys.openpgp.org/search?q=6A207A58428BC47BA9AC0029392ABDC140E3041A).

**The API is not frozen.** This is a `0.x` line: anything can still move between minor
versions, and the [changelog](CHANGELOG.md) calls out separately every change that alters
what a verifier accepts or rejects — those are the ones that can quietly let something
through.

Coming from **0.6.0**: recompile. `FederationTrustEvaluator`, `IssuerTrustInput`,
`RpFederationConfig` and the starter's `Federation` gained parameters, each with a default:
Kotlin sources that call the constructors compile as they did, Java sources have to pass the new
parameters, as does a saved reference such as `::IssuerTrustInput`, and binaries do not link.
A configuration that 0.6.0 took can now stop the application at startup: a request, response or
callback base that is not `https` (plain `http` is taken for the loopback only, `myapp://` never),
a blank client id, a key whose `key_ops` rule out its use. A DCQL query with a member OpenID4VP
1.0 does not define is refused when the request is built. Code that builds an `IssuerTrustInput` for `X509TrustEvaluator` sets
`format = CredentialFormat.MDOC`. If your list of mdoc issuers has both a CA and a signer it
certifies, the signer is now trusted for the document types of both. The changelog's 0.7.0 section
has the details, and what the verifiers newly refuse or accept.

Coming from **0.5.0**: recompile. `VerificationContext` gained a tenth parameter, with a
default: Kotlin sources that call its constructor or `copy` compile as they did, Java
sources have to pass it, and binaries do not link. A request with `claim_sets` now gets
back the claims of one combination, the first that is satisfied, and no longer every claim
that was satisfied. For an outcome read around the expiry of its transaction, expect
`Expired` where 0.5.0 could still hand out the claims. A claims path for an SD-JWT VC may
no longer index an array: use `null`, and name the elements in `values`. A requested object
or array with all its content withheld is now `QUERY_NOT_SATISFIED`.
`FederationTrustEvaluator` tries the other superiors an issuer lists when one does not lead
to the anchor, and starts no new fetch after 30 seconds, a new parameter. Transaction ids
are 30 characters, for a `TransactionStore` that keeps them in a fixed width. The starter
moves to Spring Boot 4.1.4 and raises Jackson to 3.1.10; an application built with Spring
Boot's dependency management takes these versions from its own BOM, and has to do both
itself. The changelog's 0.6.0 section has the details.

Coming from **0.4.0**: no API change, but less verifies. A signature is checked only under
ES256, ES384, ES512, PS256, PS384 or PS512, and an RSA key only from 3072 bits, as IT-Wallet
1.4.7 asks (tests ATT-004 and ATT-006). An issuer, a wallet, a status list or a federation
that signs RS256, or with a 2048-bit RSA key, no longer verifies. A credential signed with
an unlisted algorithm is `INVALID_ISSUER_SIGNATURE` or `INVALID_KEY_BINDING` even when its
issuer is untrusted, where 0.4.0 said `UNTRUSTED_ISSUER`. The starter also declares Gradle
constraints that raise Tomcat and Jackson past their advisories; an application built with
Spring Boot's dependency management takes these versions from its own BOM, and has to
raise them itself.
The changelog's 0.5.0 section has the details.

Coming from **0.3.0**: recompile — several constructors gained parameters with defaults,
which keeps sources compiling but not binaries linking. An outcome is read with the
`PollToken` that `start()` returns, `awaitOutcome(txId, pollToken)`: the transaction id
alone reads nothing. `Verified.claims` is an allowlist, and issuer plaintext nobody asked
for is no longer returned. A DCQL query for an SD-JWT VC without `meta.vct_values` is refused
when the request is built, and every key of `TrustAnchorConfig` needs its `kid`. The changelog's
0.4.0 section lists the rest, under *Breaking* and *Changed*.

Coming from **0.2.0**: `Verified.claims` no longer carries the issuer envelope. `iat`, `exp`,
`nbf`, `cnf`, `status`, `sub`, `aud` and `jti` are stripped — each is stable per credential,
so passing them on would let anything downstream link two verifications of the same person.
Code that read `iat` or `exp` from the claims must stop.

### Reading the outcome

`start()` returns a `StartedTransaction`. Its id travels in the QR code, in `state` and in
the request and response URIs, so it is **public**: anyone who sees the checkout's screen,
or the link a same-device user was sent, has it. It lets a wallet post a response; it never
reads an outcome. `awaitOutcome(txId, pollToken)` does, with the `PollToken` that `start()`
returned to the checkout alone or, same-device, the one `consumeResponseCode` hands the
user-agent that came back with the response code. Keep the token in a server-side session
or an HttpOnly cookie, never in a URL or a log. `consumeResponseCode` asks for nothing the
redirect URL does not carry: before calling it, check that the returning browser holds the
session that started the transaction, and otherwise leave the code unspent.

`FlowOutcome.Verified` means that the issuer is trusted — under a federation, for the
credential type presented — and that type is the one requested; that the signature, the key
binding and the validity window check out; that the credential is not revoked, when it
carries a status reference; and that the claims the query asked for are present (all of
them, or one combination its `claim_sets` allows), each equal to one of its `values` when
the query names any. A presentation that falls short is rejected, `QUERY_NOT_SATISFIED`. A
query for an object or an array is answered when it holds a value, disclosed or in
plaintext, or when the issuer signed it with nothing to disclose; it promises nothing about
which members, so name every member you depend on. Without `values`, judging the value is
the application's job: a card disclosing `constant_attendance_allowance: false` is verified,
and is not an entitlement — the demo checks the value itself.

For an SD-JWT VC, `Verified.claims` holds the requested claims that are present (when the query
has `claim_sets`, those of the first combination satisfied), plus `iss` and `vct`; for a query
without `claims`, what the holder disclosed, plus `iss` and `vct`. Nothing else: not
what a wallet disclosed beyond the request, not an issuer's plaintext claim nobody asked for,
never the issuer envelope (`iat`, `exp`, `cnf`, `status` and the rest).

### Age verification

`AgeVerificationFlow` asks a wallet for a Proof of Age under the EU Age Verification Profile;
with the request below, whether its holder is over 18, and nothing else. The request travels
whole in an `av://` link, unsigned, and the wallet posts back an mdoc, which `verifier-mdoc`
verifies. One wallet has answered it so far, the test app of the Danish AltID (what that does
not show: [SECURITY.md](SECURITY.md#production-readiness)).

```kotlin
dependencies {
    implementation("dev.zilath:verifier-openid4vp:0.7.0") // the starter brings it
    implementation("dev.zilath:verifier-mdoc:0.7.0")
}
```

```kotlin
val issuers = X509TrustAnchor.fromPem(issuerPem, docTypes = setOf("eu.europa.ec.av.1"))
val flow =
    AgeVerificationFlow.withInMemoryStore(
        AgeVerificationConfiguration(
            responseUriBase = "https://shop.example/age/response",
            trustEvaluator = X509TrustEvaluator(issuers, clock),
        ),
        MdocCredentialVerifier(),
        clock,
    )

val started = flow.start(PresentationRequest.forAgeOver(18))
// started.qrPayload is the link: a QR code, or something to tap on the phone with the wallet.
```

**`Verified` does not mean old enough.** It means that the document is genuine and answers this
request; `age_over_18` may be there and be `false`. Read the value, and let only a `true` pass:

```kotlin
fun isOver18(outcome: FlowOutcome): Boolean =
    outcome is FlowOutcome.Verified &&
        (outcome.claims.claims["eu.europa.ec.av.1"] as? JsonObject)?.get("age_over_18") == JsonPrimitive(true)
```

The endpoint is the application's: a `POST` to `/age/response/{id}` with a form body, which goes to
`flow.handleWalletResponse(TransactionId(id), DirectPostBody(form))`. If the application takes no
file uploads, set `spring.servlet.multipart.enabled=false`: Spring reads a multipart body before it
looks at what the endpoint accepts, and the container writes its parts to temporary files (the
starter refuses one, on its own endpoints only). Answer the wallet in JSON: 200 and `{}`
for `Verified`, whatever the age, and for `WalletErrorAcknowledged`; for anything else 400, with a
sentence for the user that is always the same, never the `detail`. The checkout reads the outcome
with `awaitOutcome(started.id, started.pollToken)`. `handleWalletResponse` blocks the calling thread
until the verification is done, its network fetches included where there are any (for SD-JWT VC,
trust and status, each bounded by the fetcher's total timeout, 10 s by default with
`HttpDocumentFetcher`): call it on a thread that may block, never on an event loop.

- **Whom to trust.** Zilath ships no trust list. For AltID the guide "Technical Integration:
  AltID" prints the issuer certificates, one for its test environment and one for production
  (Table 13), and asks verifiers to be ready for more than one: `fromPem` takes several. Pin
  the certificate of the environment the deployment serves: in production the production signer
  alone, with its successor beside it during a renewal, never the test one, whose attestations
  are of test identities. Pin the signer, not the public CA above the production one, which
  certifies others too: every certificate in the text `fromPem` reads becomes an anchor, so a
  file with the signer's chain trusts that CA as well.
- **Which app answers.** `av://` is not reserved to anyone, so any app on the phone may take the
  link. `authorizationEndpoint` puts the app link of one wallet in its place.
- **Beside the Spring Boot starter**, declare the flow with `@Bean(defaultCandidate = false)` and
  inject it by name (`@Qualifier`). As a plain bean it is a `VerificationFlow` like any other, and
  the starter would step back and serve its own endpoints with it. Build its verifier and its
  trust evaluator inside that method too: as plain beans they can end up, with no error, in the
  starter's flow, which would then refuse every SD-JWT VC or, with a trust evaluator of your own,
  trust the issuers of the age documents for them. The response path must not be the starter's
  `/openid4vp/response`, and with Spring Security it needs what the wallet endpoints
  [below](#with-spring-security) need.

What the profile leaves undefended, above all that whoever receives the link can answer it, is
in [SECURITY.md](SECURITY.md#boundaries-the-library-does-not-defend).

### Revocation

An SD-JWT VC that carries a `status` reference is checked by the application's
`StatusChecker`; one without it is not revocable, and the checker is never called for it. An
mdoc that carries a `status` is rejected, without asking the checker.
The library's checker for Token Status Lists is `OAuthStatusListChecker`, and the only piece
it needs from the application is a `StatusListFetcher`, the network access: declare a
`StatusListFetcher` bean and no `StatusChecker`, and the starter configures an
`OAuthStatusListChecker` around it. What the checker validates, and what the fetcher must
enforce on its own — timeouts, response size, redirects, private address ranges — is in
[SECURITY.md](SECURITY.md) and [docs/privacy-by-design.md](docs/privacy-by-design.md) §5.
`HttpDocumentFetcher` enforces all of it over the JDK's sockets and TLS, connecting only
to the addresses it checked — through no proxy, as SECURITY.md says; `HttpFederationFetcher`
does the same for a `FederationTrustEvaluator`. Keep one evaluator for the life of the
application, and give the status lists a fetcher of their own:

```kotlin
@Bean
fun statusListFetcher(): StatusListFetcher = HttpDocumentFetcher()
```

`HttpDocumentFetcher` refuses a response over 1 MiB, and that bounds a status list before the
checker's own cap (16 MiB inflated) does: for a list that travels larger, raise it with
`HttpDocumentFetcher(maxResponseBytes = ...)`, or every lookup in it ends `UNKNOWN`.

**A `StatusChecker` that always answers `VALID` switches revocation off.** It is only ever
called for a credential that carries a status reference, so a constant `VALID` is the wrong
answer for every revoked one. The demo declares a `StatusListFetcher` and no
`StatusChecker`, so the starter checks revocation with `OAuthStatusListChecker`, as a
deployment would.

### With Spring Security

With `spring-boot-starter-security` on the classpath, the default configuration asks every
request for a login and every POST for a CSRF token. A wallet has neither, and every holder
would be turned away. Give the wallet-facing paths a chain of their own, ahead of the
application's:

```kotlin
@Bean
@Order(1)
fun walletEndpoints(http: HttpSecurity): SecurityFilterChain =
    http
        .securityMatcher("/openid4vp/request/**", "/openid4vp/response/**", "/.well-known/openid-federation")
        .authorizeHttpRequests { it.anyRequest().permitAll() }
        .csrf { it.ignoringRequestMatchers("/openid4vp/request/**", "/openid4vp/response/**") }
        .sessionManagement { it.sessionCreationPolicy(SessionCreationPolicy.STATELESS) }
        .build()
```

Why this shape:

- The wallet holds no session and no CSRF token. Its requests are authorised by the
  transaction id, the nonce and the encrypted response, not by an ambient credential such as
  a session cookie, which is what CSRF protection guards; so these paths go without it, and
  no session is created for them.
- **Never `csrf.disable()` or `permitAll()` on the whole application** to make the wallet
  work: that strips the protection from every page that does rely on a session. Declaring
  a `SecurityFilterChain` bean also replaces Spring Boot's default one, so the rest of the
  application needs a chain of its own, at a later order.
- `securityMatcher` keeps Spring Security's default response headers on these paths, where
  `web.ignoring()` would take the paths out of Spring Security altogether, and the
  `Cache-Control: no-store` the endpoints set stays.
- The request object is fetched by GET or by POST: the starter announces
  `request_uri_method=post`, so a wallet may POST to `/openid4vp/request/{txId}`, and that
  path is exempt from CSRF as the response path is.
- `/.well-known/openid-federation` is the relying party's entity configuration, which the
  starter serves when `zilath.openid4vp.federation.entity-id` is set (and refuses to start
  if the relying party configuration then has no federation identity). Federations and
  wallets read it anonymously. IT-Wallet 1.4.7 requires `policy_uri` and `logo_uri` in it: set
  `federation.policy-uri` and `federation.logo-uri` too.

## Build

Requires JDK 21 (a Gradle toolchain will pick it up).

```sh
./gradlew build
```

## Try the demo

A fake event checkout that unlocks a companion ticket by presenting the test PID from a
wallet, with the PagoPA conformance tool acting as the wallet.

**Node 22.13 or later is required** (on the 23 line, 23.4 or later) — the tool imports
`node:sqlite`, which became available unflagged in those releases, and on a runtime without it
the tool hangs rather than failing cleanly. With `nvm`: `source ~/.nvm/nvm.sh && nvm use 22`,
then run the steps below from that same shell. The script checks this for you before doing
anything else.

1. Generate a self-signed RP certificate (the wallet requires the `x509_hash` scheme):

   ```sh
   mkdir -p demo-keys && cd demo-keys && \
   openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
     -keyout rp-key.pem -out rp-cert.pem -days 30 -nodes -subj "/CN=localhost" && \
   cat rp-cert.pem rp-key.pem > rp-combined.pem && cd ..
   ```

2. Start the app (trust is bootstrapped against the tool's local anchor):

   ```sh
   ZILATH_TRUST_ANCHOR_ID=https://localhost:3001 ZILATH_TRUST_ANCHOR_TOFU=true \
   ZILATH_INSECURE_TLS=true ZILATH_PID_VCT=urn:eudi:pid:it:1 \
   ZILATH_RP_PEM_PATH=$PWD/demo-keys/rp-combined.pem \
   ./gradlew :demo-checkout:bootRun
   ```

3. Open <http://localhost:8080/demo> and click "Ho diritto al biglietto accompagnatore". The
   QR page shows, under the QR, the command for the test wallet with the QR's authorize URL
   filled in: a wallet starts from that URL, and the transaction id alone opens nothing on
   the demo pages to anyone but the browser that started the purchase.
4. Let the test wallet present the PID (transactions live 5 minutes, so use a fresh page):

   ```sh
   ./scripts/run-demo-wallet.sh '<authorize URL>'
   ```

   The script runs only the conformance tool's happy-flow tests, and there is a reason:
   the other suites deliberately post authorization *error* responses, and an OpenID4VP
   transaction is single-use — the first error response consumes its nonce, so everything
   after it correctly gets `REPLAY` and the happy flow finds the request endpoint already
   closed. One transaction cannot serve the whole suite. For the full run, see
   [docs/conformance](docs/conformance/).

   Some conformance assertions fail even in the happy flow: they are the known gaps in
   [docs/note-divergenze.md](docs/note-divergenze.md), not regressions. What decides
   whether the presentation went through is the transaction itself: the QR page in the
   browser that started it moves on to the ticket once the presentation is verified.

   With the tool's 1.2.1 release, the one the script runs, the PID does not verify: it is
   rejected `UNTRUSTED_ISSUER`, because its trust chain puts `authority_hints` in a
   subordinate statement, which the library refuses (pagopa/wallet-conformance-test#238).
   The page then reads "Verifica non riuscita", and the application's log says which check
   rejected it. A PID that passed the trust check would meet the next one: its status list
   is under `credential-issuer.wct.example.org`, and without the hosts entry the tool's
   README asks for, mapping that name to 127.0.0.1, it is rejected `STATUS_CHECK_FAILED`.

5. Once a presentation is verified, the page turns into a nominative companion ticket; the
   "ricevuta di verifica" link is the signed receipt a venue would keep — outcome, the
   venue's entitlement verdict and the time, never a document or a claim value. The demo
   signs it when the ticket or the receipt page is opened, after its own rule has been applied.

   The demo pages answer only the browser that started the transaction, which holds its
   session cookie: open the ticket and the receipt there. With the tool's 1.2.1 release the
   PID does not get this far; the simulated card below does.

### Simulated CED mode

The same checkout can ask for a **simulated European Disability Card** instead of the PID —
the ticket then unlocks on the *entitlement*, not on identity. The real CED has been a
production IT-Wallet credential on app IO since December 2024: configuration
`dc_sd_jwt_EuropeanDisabilityCard` of the issuer `https://eaa.wallet.ipzs.it/1-0`, whose
metadata advertises `vct: https://ta.wallet.ipzs.it/vct/v1.0.0/europeandisabilitycard`
(verified against the production entity statement on 2026-08-25, and present in the one
served on 2026-09-24 that the tests replay; the same URL serves the credential type
metadata — newer issuer versions may adopt the spec's `urn:eudi:<type>:it:1` vct convention
instead, and since the vct is compared exactly, `vct_values` must name the one the cards
carry).

Two things stand between that card and a private relying party. Production verification by
private relying parties does not exist yet. And the library was not ready for it either:
**0.3.0 cannot verify any genuine card of that issuer**, even once verification is allowed —
the production federation's trust chain ended untrusted, and past that a status list token
in the IT-Wallet form was refused. Since 0.4.0, in tests, the production federation's
documents as served, untouched, are trusted for the issuer's real key, and a synthetic card
shaped as IT-Wallet 1.4.6 writes it verifies against the same documents re-signed under
test keys; but the issuer advertises status assertion and attestation endpoints rather than
a status list, and a card whose status carries only an assertion or an attestation is still
rejected. The details, and what else the tests do not show, are in
[SECURITY.md](SECURITY.md#production-readiness).

The simulation therefore mirrors the real claim names (`given_name`, `family_name`,
`constant_attendance_allowance`, `expiry_date`) under an openly fake vct and federation — it
never impersonates the real issuer — and discloses only that minimized subset (never
portrait, birth date or document number). Note the semantic limit of the real claim:
`constant_attendance_allowance` covers the attendance allowance, not every card printed with
the companion "A".

```sh
./scripts/run-ced-wallet.sh init
ZILATH_TRUST_ANCHOR_ID=https://anchor.ced-sim.zilath.invalid \
ZILATH_TRUST_ANCHOR_JWKS_PATH=$PWD/demo-keys/ced-sim/anchor-jwks.json \
ZILATH_DEMO_CREDENTIAL_MODE=ced-sim ./gradlew :demo-checkout:bootRun
# then, with the command the QR page shows:
./scripts/run-ced-wallet.sh '<authorize URL>'
```

For the full conformance run against this RP, see [docs/conformance](docs/conformance/).

## Contributing

Issues and pull requests are welcome — read [CONTRIBUTING.md](CONTRIBUTING.md) first, in
particular the red lines the project will not cross. Contributions are covered by the
[Contributor License Agreement](CLA.md), accepted by signing off your commits
(`git commit -s`).

## Security

Found a vulnerability? **Do not open a public issue** — see [SECURITY.md](SECURITY.md) for
the private reporting channel, the boundaries this library deliberately does not defend,
and the current state of cryptographic review.

## License

AGPL-3.0, with a commercial licence available as an alternative. What separates the two is
not whether you make money from it: it is **whether the software that incorporates the
library is open or closed**.

The AGPL does not forbid commercial use. It is, however, strong copyleft, and incorporating
the library into an application is generally understood to produce a work based on it:
conveying that application means giving recipients its Corresponding Source under the same
licence, and — this is what separates the AGPL from the GPL — letting users interact with a
modified work over a network means offering them that source too, even though no copy was
ever distributed. So:

- **open software** — use it freely and at no cost, including inside a paid service;
- **closed software** — the AGPL terms cannot be met, and the commercial licence applies.

The second case covers proprietary ticketing and venue systems, which is the setting this
library was written for. The commercial licence is the project's only intended source of
revenue: contact the author.

Where that cost falls is a property of the model rather than an accident of it — on
organisations that choose to keep their own software closed. **The person being verified
never pays and is never metered.** Not because the price was set that way, but because it
is a stated constraint of the project: section 4 of the [CLA](CLA.md). The project may not
be transferred to anyone who has not accepted that section in writing — and a transfer made
without it does not carry the relicensing right along with it.

The commercial licence only ever exists *alongside* the open one. Every release stays
available under the AGPL-3.0, or another licence approved by the Open Source Initiative
granting at least the same freedoms, and no feature is withheld from it.
