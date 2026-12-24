# Releasing to Maven Central

Read this before the first release, not during it.

> **A version published to Maven Central can never be deleted, replaced or amended.** Not by
> you, not by Sonatype. If a release goes out with the wrong artifacts, a broken POM or a
> secret in a jar, the only remedy is to publish another version and live with the first one
> being there forever. That is why nothing in this build uploads anything: Gradle produces a
> bundle locally, and a human uploads it.

## One-time setup

None of this is automated on purpose — each step needs an account or a key that belongs to a
person, not to a build.

### 1. Claim the `dev.zilath` namespace

The groupId is the reverse-DNS form of `zilath.dev`, so the Central Portal verifies it by
asking for a DNS record on that domain.

1. Sign in at <https://central.sonatype.com> and add the namespace `dev.zilath`.
2. The Portal shows a verification key. Add it as a **TXT record on `zilath.dev`**.
3. Wait for propagation, then press verify in the Portal.

Check the record actually resolves before pressing verify:

```sh
dig +short TXT zilath.dev
```

If you ever let `zilath.dev` lapse, whoever registers it next gets its DNS and every mailbox
on it. Keep the domain renewed, and give the Central and GitHub accounts an address outside
it, with two-factor authentication.

### 2. Create a Central Portal user token

Account → *Generate User Token*. It gives a username and a password, which are **not** your
account credentials and can be revoked and regenerated without touching the account.

The Portal hands them over as an XML snippet for `~/.m2/settings.xml`. **Ignore the XML.**
That file is Maven's, this build is Gradle, and nothing here reads it — creating it would
put two credentials in cleartext on disk for no benefit. Take the two values out and put
them in the keychain instead. These prompt for the value, so it stays out of shell history:

```sh
security add-generic-password -a "$USER" -s zilath-central-user -w
security add-generic-password -a "$USER" -s zilath-central-pass -w
```

Then close the page without saving the snippet anywhere. If the values are ever lost they
cannot be recovered — regenerate the token, which takes seconds.

### 3. Create and publish a signing key

Central requires every artifact to carry a detached GPG signature, and it checks the public
key against the public keyservers.

Generate it **yourself**, in your own terminal — the passphrase is the whole point of the
key, and a signing key whose passphrase someone else chose is not your signature.

```sh
gpg --batch --gen-key scripts/gpg-release-key.params   # prompts for the passphrase, and only that
gpg --list-secret-keys --keyid-format=long     # note the key id and the fingerprint
gpg --send-keys --keyserver keys.openpgp.org <KEY_ID>
```

RSA 4096, sign-only, three years. RSA rather than Ed25519 because what matters here is that
the signature verifies in whatever tool meets the artifact, forever; expiry is safe because
signatures made while the key was valid stay valid. The build signs with an expired key without
a word; `verify-bundle.sh` refuses the bundle that comes out. Check the date before a release
all the same (`gpg --list-secret-keys`).

A new key also means a new `RELEASE_KEY` in `scripts/verify-bundle.sh` and a new fingerprint in
the README.

The user id goes on a public keyserver and stays there. Decide the name and email before
generating, not after.

Store **only the passphrase** in the keychain:

```sh
security add-generic-password -a "$USER" -s zilath-signing-pass -w
```

The key itself does not go in the keychain. It is already on this machine, in the GnuPG
keyring, protected by that passphrase — copying it into a second store would mean two
things to guard, two things to rotate and two things to leak, for no gain. The release step
exports it into an environment variable of the one command that builds the bundle.

Note that `gpg --armor --export-secret-keys` emits the key **still protected by the
passphrase**: that is why the build needs both `ZILATH_SIGNING_KEY` and
`ZILATH_SIGNING_PASSWORD`, and why the exported blob on its own is not enough to sign with.

**Never** put the key in the repo, in an environment file, or in a CI variable that prints
on failure.

#### Back up two files, in two different places

```text
~/.gnupg/private-keys-v1.d/          the private key material
~/.gnupg/openpgp-revocs.d/<FP>.rev   the revocation certificate, created automatically
```

Do not back up those directories by copying them. Export instead — an export is one
self-contained file that restores on any machine, while the on-disk format is version- and
agent-specific (this installation uses `keyboxd`, which already changed where public keys
live).

```sh
umask 077
gpg --armor --export-secret-keys <FINGERPRINT> > /Volumes/<encrypted-media>/zilath-signing-key.asc
```

Write it straight to the encrypted medium, never into this checkout and never into your
home directory "for a second". A secret key sitting in a git working tree is how secret
keys end up in commits.

Then check that it restores, in an empty keyring that stays on the same medium and goes away
however the check ends:

```sh
(
    GNUPGHOME="$(mktemp -d /Volumes/<encrypted-media>/restore.XXXXXX)" || exit 1
    export GNUPGHOME
    trap 'gpgconf --kill all; rm -rf "$GNUPGHOME"' EXIT
    trap 'exit 1' INT TERM
    gpg --import /Volumes/<encrypted-media>/zilath-signing-key.asc
    gpg --list-secret-keys <FINGERPRINT>
)
```

The last command lists the key, or says that there is no secret key.

The **revocation certificate** is the file everyone forgets, and it is the one that decides
what happens on the bad day. With it you can announce that the key is dead even if you no
longer have the key. Without it, a key that is lost or compromised stays valid-looking
forever, and every future signature made with it is indistinguishable from yours.

So: the exported key and the revocation certificate go in **different** places. Whoever
holds the revocation certificate can revoke your key; whoever holds both can revoke it and
sign as you. Encrypted backup for the key, somewhere separate and offline for the
revocation certificate.

## The order, and why it is this one

**Merge the release pull request BEFORE uploading, then tag only after the upload
succeeded.** Not the other way round, and this is worth stating because the other way round
is tempting and was tried once, on `0.3.0`, at a cost.

The temptation: the release pull request bumps the version in `README.md`, so it advertises
a version Central does not have yet, and merging it first feels like publishing a lie. So
the upload goes first, and then the merge has to follow within minutes — otherwise `main`
says `0.2.0` while the world downloads `0.3.0`, which is the same lie pointing the other
way. That window is too narrow for a review to fit in, and on `0.3.0` the merge landed
while automated review was still running: **merging a pull request stops the review, the
slot is spent, and the reading never happens.** What it would have caught that day was a
wrong date in the changelog.

So the window is not the thing to optimise. Take the order that leaves room to think:

| | |
|---|---|
| 1 | Open the release pull request: version, changelog, README, migration note |
| 2 | **Wait for the review to finish.** No deadline is pressing; nothing is published yet |
| 3 | Merge |
| 4 | From `main`: build the signed bundle, verify it, upload |
| 5 | **Release the staged deployment in the Portal.** Validation is not publication |
| 6 | **Tag `vX.Y.Z` only now**, on the merge commit, signed with the artifact key |

Between step 3 and step 5 the README names a version not yet on Central. That is minutes,
under your hand, and the tag is what settles it: **a tag exists only for a version that is
actually published**, so `git tag` is the honest answer to "what is out there", not the
README. If an upload fails, no tag is created and the next attempt costs nothing.

## Before you sign anything: `GPG_TTY`

```sh
export GPG_TTY=$(tty)
```

In the shell you are releasing from, once per shell — or in your profile, once and for all.

Without it `git tag -s` fails with `gpg: signing failed: Inappropriate ioctl for device`,
which names the symptom and hides the cause: `pinentry-curses` needs to know which terminal
to draw the passphrase prompt on, and only `GPG_TTY` tells it.

The confusing part, and the reason this is easy to hit late: **exporting the signing key
works without it.** `gpg --armor --export-secret-keys` is run by your interactive shell and
inherits its terminal, so step 3 below succeeds and the bundle gets signed. `git tag -s`
invokes gpg with its own redirected streams, so the prompt has nowhere to appear. The
release therefore fails at the very last step, after the artifacts are already published and
irreversible — which is a bad place to discover a missing environment variable. (Hit on
2026-09-02, tagging 0.2.0 and 0.3.0 after both were on Central.)

If `pinentry-mac` is installable on your machine it is the nicer answer — a graphical prompt
that can keep the passphrase in the Keychain — but it needs a writable Homebrew, so it is not
available everywhere and `GPG_TTY` is what this file assumes.

## Cutting a release

1. **Decide the version and make it real.** Set it in `build.gradle.kts` (the `subprojects`
   block) — the bundle task refuses to run on a `-SNAPSHOT`.

2. **Make sure the tree is clean and green.**

   ```sh
   ./gradlew build
   git status --porcelain     # must be empty
   ```

   Then look up the pinned versions in `gradle/libs.versions.toml` against the advisory
   databases (<https://osv.dev>, <https://github.com/advisories>), at least for the
   libraries that parse what a wallet or a federation sends: Nimbus JOSE+JWT, the EUDI
   SD-JWT library, kotlinx-serialization, Multipaz for `verifier-mdoc`, and Spring Boot for
   the starter. The pins are frozen on purpose, so nothing else will tell you that one of them
   has an advisory. Look at the vendors' own pages too, since the two databases do not show
   all of their advisories: <https://spring.io/security>,
   <https://tomcat.apache.org/security-11.html>, and the Security tab of the GitHub
   repositories of jackson-core, jackson-databind and Multipaz. A version bump belongs in
   its own pull request, before the release one.

   Every dependency and plugin is checked against the SHA-256 recorded in
   `gradle/verification-metadata.xml`, and the build fails on anything missing or different.
   A pull request that changes a version, adds a dependency or a plugin regenerates the file
   in the same pull request, from an EMPTY Gradle home and with every task run, so that
   every configuration is resolved the way CI resolves it. A warm cache hides metadata files
   a fresh machine downloads: the first version of the file passed locally and failed in CI.

   ```sh
   export GRADLE_USER_HOME="$(mktemp -d)"
   ./gradlew --write-verification-metadata sha256 clean build dokkaGeneratePublicationHtml \
       javadocJar sourcesJar --rerun-tasks --no-build-cache
   ./gradlew clean build --offline   # must pass from that cache alone
   ```

   Read the diff of the file before committing it: every new line is an artifact the
   release will be built from. An `also-trust` line means that the bytes of an already
   pinned version changed: stop, and compare with the checksum the publisher shows. CI
   refuses the file while one is there. CI is also the second network the checksums are
   compared from, the documentation generator's included.

   Then **re-read `README.md`, `SECURITY.md` and `docs/privacy-by-design.md` against the
   code being released**: every sentence about what the library does, keeps, returns or
   refuses, every boundary and every known limit, and every "planned for" or "not released
   yet" that this release makes true or false. Open the code each sentence describes;
   memory and the changelog are not the code. No test reads prose, and prose drifts: the
   fourth internal review found a boundary in `SECURITY.md` that the code did not enforce,
   a known limit whose stated reason no longer held, and a fix announced for a version that
   had shipped without it. Correct what is wrong in the release pull request, before the
   review starts.

3. **Build the bundle, handing the signing key to that command alone.**

   ```sh
   ZILATH_SIGNING_KEY="$(gpg --armor --export-secret-keys <FINGERPRINT>)" \
   ZILATH_SIGNING_PASSWORD="$(security find-generic-password -a "$USER" -s zilath-signing-pass -w)" \
     ./gradlew --no-daemon centralBundle
   ```

   Do not `export` them: every later command of the shell would inherit both, and a Gradle
   daemon would keep them after the build. Without `ZILATH_SIGNING_KEY` the build simply does
   not sign, and `centralBundle` refuses to produce an unsigned bundle rather than letting you
   discover it at upload time.

   The result is `build/central/zilath-central-bundle.zip`, containing every module in
   `publishedModules` (`gradle/publishing.gradle.kts`), each with its jar, sources jar, Dokka
   javadoc jar, POM, signatures and checksums. The demo applications are not published.

   That list can be longer than the release: a module is added to it as soon as it exists,
   so that every build checks its POM and its published runtime classpath, and it ships only
   once "What gets published" below says yes. Until then the next step refuses the bundle.
   To release without such a module, take it out of `publishedModules` for that release.

   The staging tree is emptied first, automatically. It has to be: it survives between
   builds, so a bundle built on top of it would otherwise carry artifacts from an earlier
   release straight into an upload that cannot be taken back.

4. **Look inside the bundle before uploading.** This is the last moment at which anything is
   reversible.

   ```sh
   ./scripts/verify-bundle.sh 0.6.0     # the version you are releasing
   ```

   It checks four things and **exits non-zero** if any fails, because a check that only
   prints its findings is one that eventually gets scrolled past:

   - every artifact belongs to the version being released — asserted positively against the
     expected version, not by excluding one old version somebody remembered — and is one of the
     five files a module publishes;
   - every artifact has its `.asc`, `.md5` and `.sha1`, the checksums are the artifact's
     (`.sha256` and `.sha512` too, when they are there), and the signature is valid and made by
     the release key, not expired. It needs `gpg`, with the public half of that key in your
     keyring;
   - nothing from `demo-checkout` or the test fixtures got in;
   - the bundle holds exactly the modules marked "yes" under "What gets published", no more
     and no fewer, each with its five files. The script carries the same list (`EXPECTED_MODULES`), and the two change
     together: shipping a module for the first time means editing both, which is the
     decision to ship it.

   On a bundle that is fine it ends with one `OK` line. On a bundle that is not, it prints what
   is wrong and refuses — and nothing it reports is fixable after an upload. To eyeball the
   contents yourself as well: `unzip -l build/central/zilath-central-bundle.zip`.

5. **Upload.** Either drop the zip in the Portal's *Publish* page, or use the API with the
   user token from step 2:

   ```sh
   TOKEN_USER=$(security find-generic-password -a "$USER" -s zilath-central-user -w)
   TOKEN_PASS=$(security find-generic-password -a "$USER" -s zilath-central-pass -w)

   # The header goes through stdin: on curl's command line, any process could read it.
   DEPLOYMENT_ID=$(printf 'Authorization: Bearer %s' \
     "$(printf '%s:%s' "$TOKEN_USER" "$TOKEN_PASS" | base64)" |
     curl -sS --fail-with-body -X POST \
       https://central.sonatype.com/api/v1/publisher/upload \
       -H @- \
       -F bundle=@build/central/zilath-central-bundle.zip)

   [ -n "$DEPLOYMENT_ID" ] || { echo "upload failed: no deployment id" >&2; exit 1; }
   echo "$DEPLOYMENT_ID"
   ```

   `--fail-with-body` matters: without it `curl` exits 0 on an HTTP 401 or 500 and prints
   the error into your variable, so a failed upload looks like a successful one until you
   go looking for a release that was never staged.

   The Portal validates the bundle and leaves it in a staged state. **Validation passing is
   not publication.** Review the staged deployment, then release it deliberately.

   The API shape has changed before; if the call is rejected, trust the Portal documentation
   over this file and correct this file afterwards.

6. **Tag and push, only once the Portal says the deployment is PUBLISHED.**

   Not after the upload, and not after validation: a staged deployment that validated is not
   a release, and a tag on one claims a version nobody can download.

   ```sh
   export GPG_TTY=$(tty)   # if you have not already; see the section above
   git tag -s -u 6A207A58428BC47BA9AC0029392ABDC140E3041A v<version> -m "v<version>"
   git push origin v<version>
   ```

   `-u` names the key explicitly, and it is not decoration. `git tag -s` on its own signs
   with `user.signingKey`, or — when that is unset, as it is here — with whatever key git can
   find for the committer's email address. That may happen to be the release key today and
   silently be a different one tomorrow, which would leave tags and jars making different
   claims of authorship. The fingerprint is the same one `ZILATH_SIGNING_KEY` carries, so the
   tag and the artifacts say the same thing. (Configuring `user.signingKey` is the other way;
   naming it here keeps the command true regardless of anyone's git config.)

   Verify before pushing, because a tag pushed wrong is a tag someone has to be told about:

   ```sh
   git tag -v v<version>
   ```

   Tagging after publication rather than before keeps the repository from claiming a release
   that does not exist — and makes `git tag` the honest answer to "what is out there".

7. **Set the next development version** back to `-SNAPSHOT` and commit.

## What gets published

| Module | Published |
|---|---|
| `verifier-core` | yes — without its test fixtures |
| `verifier-openid4vp` | yes — without its test fixtures, the store contract test among them |
| `verifier-trust-itwallet` | yes |
| `verifier-spring-boot-starter` | yes |
| `verifier-mdoc` | yes, since 0.6.0 |
| `demo-checkout` | no — an application, not an artifact to depend on |

The test fixtures of `verifier-core` are deliberately excluded: they were written for our own
tests, not as a supported API, and publishing them would commit us to keeping them stable
forever. Adding them later is easy; removing them later is impossible. Those of
`verifier-openid4vp` are excluded too; the store contract test among them is meant for
integrators, who take it from the repository, not from Maven Central.

## Before the first release

Nothing outstanding as of 2026-09-01. Both blockers that stood here are closed:

- the repository is public since 2026-08-30, so the POM `url` and `scm` resolve;
- the unverified status list signature is fixed — the token is validated before it is
  believed.

What remains is not a blocker but worth reading once: **the API is not frozen**. Publishing
a release puts these coordinates in front of people permanently, and a `0.x` line is the
promise that they may still move. Say so in the release notes rather than letting somebody
infer stability from the mere fact of a Central release.
