#!/bin/bash
#
# Checks a Maven Central bundle before it is uploaded — the last moment at which anything
# about a release is still reversible.
#
# This is a script and not a paragraph of commands in docs/releasing.md because a check
# that only prints its findings is a check that gets ignored. This one exits non-zero.
#
#   usage: scripts/verify-bundle.sh <version> [bundle.zip]
#
set -euo pipefail

VERSION="${1:-}"
BUNDLE="${2:-build/central/zilath-central-bundle.zip}"

# The modules a release ships: the "yes" rows of "What gets published" in docs/releasing.md,
# and the two move together. The build publishes every module in publishedModules
# (gradle/publishing.gradle.kts), including one that is built and checked but not yet meant
# for release; listing the released ones here, separately, is what makes shipping a module a
# decision of its own rather than a side effect of adding it to the build.
EXPECTED_MODULES="verifier-core verifier-openid4vp verifier-mdoc verifier-trust-itwallet verifier-spring-boot-starter"

# The key every release is signed with (docs/releasing.md). Its public half has to be in the
# keyring of whoever runs this.
RELEASE_KEY=6A207A58428BC47BA9AC0029392ABDC140E3041A

if [ -z "$VERSION" ]; then
    echo "usage: $0 <version> [bundle.zip]" >&2
    echo "  e.g. $0 0.2.0" >&2
    exit 2
fi
for tool in gpg openssl unzip; do
    command -v "$tool" >/dev/null || { echo "$tool is needed to check a bundle" >&2; exit 2; }
done
[ -f "$BUNDLE" ] || { echo "no bundle at $BUNDLE — run ./gradlew centralBundle first" >&2; exit 2; }

FILES=$(unzip -Z1 "$BUNDLE")
SIDE_FILES='\.(asc|md5|sha1|sha256|sha512)$'
DEPLOYABLE=$(printf '%s\n' "$FILES" | grep -v '/$' | grep -vE "$SIDE_FILES" || true)
problems=0

note() { printf '  %s\n' "$1"; problems=$((problems + 1)); }

digest_of() { openssl dgst "-$1" -r "$2" | cut -d ' ' -f 1; }

# Read from gpg's status lines, not from its exit code, which is 0 also for a signature made
# with a key that has expired: that one is EXPKEYSIG where a good one is GOODSIG. The last
# field of VALIDSIG is the fingerprint of the primary key.
signed_by_release_key() {
    status=$(gpg --batch --status-fd 1 --verify "$1.asc" "$1" 2>/dev/null || true)
    printf '%s\n' "$status" | grep -q '^\[GNUPG:\] GOODSIG ' || return 1
    printf '%s\n' "$status" | grep -q "^\[GNUPG:\] VALIDSIG .* $RELEASE_KEY\$"
}

# The first groupId, artifactId and version of a POM are the module's own: Gradle writes them
# before the dependencies, and no <parent>.
pom_value() { sed -n "s#^ *<$1>\([^<]*\)</$1> *\$#\1#p" "$2" | sed -n 1p; }

echo "Bundle: $BUNDLE"
echo "Expected version: $VERSION"
echo

# 1. Every deployable file belongs to the version being released. Asserting the expected
#    version POSITIVELY, rather than excluding one known-old one, is what catches the
#    version nobody thought to exclude. The whole path is compared, with the five files a module
#    publishes: looking for the version anywhere in the name took 0.6.0-SNAPSHOT for 0.6.0.
echo "1. every artifact belongs to $VERSION"
while IFS= read -r f; do
    [ -n "$f" ] || continue
    m=${f#dev/zilath/}
    m=${m%%/*}
    name="dev/zilath/$m/$VERSION/$m-$VERSION"
    case "$f" in
        "$name.jar" | "$name-sources.jar" | "$name-javadoc.jar" | "$name.pom" | "$name.module") ;;
        *) note "not an artifact of $VERSION: $f" ;;
    esac
done <<EOF
$DEPLOYABLE
EOF
while IFS= read -r f; do
    [ -n "$f" ] || continue
    printf '%s\n' "$DEPLOYABLE" | grep -qxF "${f%.*}" || note "beside no artifact: $f"
done <<EOF
$(printf '%s\n' "$FILES" | grep -E "$SIDE_FILES" || true)
EOF

# 2. A signature by the release key and the checksums of every deployable file, verified and
#    not only present. Derived from the bundle: a new artifact type has to be added to check 1,
#    and is then covered here. Maven Central requires .md5 and .sha1; the other two are checked
#    when they are there.
echo "2. .asc by the release key and checksums of every artifact"
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
unzip -q "$BUNDLE" -d "$WORK"
while IFS= read -r f; do
    [ -n "$f" ] || continue
    for algorithm in md5 sha1 sha256 sha512; do
        if [ ! -f "$WORK/$f.$algorithm" ]; then
            case "$algorithm" in md5 | sha1) note "missing: $f.$algorithm" ;; esac
        elif [ "$(tr -d '[:space:]' < "$WORK/$f.$algorithm")" != "$(digest_of "$algorithm" "$WORK/$f")" ]; then
            note "wrong checksum: $f.$algorithm"
        fi
    done
    if [ ! -f "$WORK/$f.asc" ]; then
        note "missing: $f.asc"
    elif ! signed_by_release_key "$WORK/$f"; then
        note "no valid signature by the release key: $f.asc"
    fi
done <<EOF
$DEPLOYABLE
EOF

# 3. Nothing that was never meant to be published.
echo "3. no demo applications, no test fixtures"
while IFS= read -r f; do
    [ -n "$f" ] || continue
    note "must not be published: $f"
done <<EOF
$(printf '%s\n' "$FILES" | grep -E 'demo-checkout|test-fixtures' || true)
EOF

# 4. Exactly the modules meant for release, each with its five files: none missing, none extra.
#    A module that is in the build but not in EXPECTED_MODULES stops the upload here instead of
#    becoming part of an immutable version nobody decided to ship. The files are the module's
#    own: another module's, put in their place with its signature and checksums, passes every
#    check above. Nothing in the bundle describes the javadoc jar, which is not compared.
echo "4. exactly the released modules: $EXPECTED_MODULES"
PRESENT=$(printf '%s\n' "$DEPLOYABLE" | sed -n 's#^dev/zilath/\([^/]*\)/.*#\1#p' | sort -u)
for m in $EXPECTED_MODULES; do
    if ! printf '%s\n' "$PRESENT" | grep -qxF "$m"; then
        note "missing module: $m"
        continue
    fi
    for suffix in .jar -sources.jar -javadoc.jar .pom .module; do
        f="dev/zilath/$m/$VERSION/$m-$VERSION$suffix"
        printf '%s\n' "$DEPLOYABLE" | grep -qxF "$f" || note "missing: $f"
    done
    base="$WORK/dev/zilath/$m/$VERSION/$m-$VERSION"
    if [ -f "$base.pom" ]; then
        of="$(pom_value groupId "$base.pom"):$(pom_value artifactId "$base.pom"):$(pom_value version "$base.pom")"
        [ "$of" = "dev.zilath:$m:$VERSION" ] || note "$m-$VERSION.pom is the POM of $of"
    fi
    if [ -f "$base.module" ]; then
        component="\"component\":{\"group\":\"dev.zilath\",\"module\":\"$m\",\"version\":\"$VERSION\","
        metadata=$(tr -d '[:space:]' < "$base.module")
        case "$metadata" in *"$component"*) ;; *) note "$m-$VERSION.module describes another module" ;; esac
        for suffix in .jar -sources.jar; do
            [ -f "$base$suffix" ] || continue
            # The entry of this very file: the module's other jar is described there as well.
            name="$m-$VERSION$suffix"
            size=$(wc -c < "$base$suffix" | tr -d '[:space:]')
            sha512=$(digest_of sha512 "$base$suffix")
            case "$metadata" in
                *"\"name\":\"$name\",\"url\":\"$name\",\"size\":$size,\"sha512\":\"$sha512\""*) ;;
                *) note "$m-$VERSION$suffix is not the file $m-$VERSION.module describes" ;;
            esac
        done
    fi
done
while IFS= read -r m; do
    [ -n "$m" ] || continue
    case " $EXPECTED_MODULES " in
        *" $m "*) ;;
        *) note "module not meant for release: $m (see \"What gets published\" in docs/releasing.md)" ;;
    esac
done <<EOF
$PRESENT
EOF

echo
COUNT=$(printf '%s\n' "$DEPLOYABLE" | grep -c . || true)

# A bundle with no artifacts passes every check above, because there is nothing for them
# to fail on. It is the quietest way a verification can say yes.
[ "$COUNT" -gt 0 ] || note "the bundle contains no deployable artifact at all"

if [ "$problems" -eq 0 ]; then
    echo "OK — $COUNT artifacts, all of $VERSION, signed by the release key, checksums verified, from the released modules only."
    exit 0
fi
echo "$problems problem(s). Do not upload: nothing above is fixable after the fact."
exit 1
