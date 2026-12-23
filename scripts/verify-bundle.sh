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

if [ -z "$VERSION" ]; then
    echo "usage: $0 <version> [bundle.zip]" >&2
    echo "  e.g. $0 0.2.0" >&2
    exit 2
fi
[ -f "$BUNDLE" ] || { echo "no bundle at $BUNDLE — run ./gradlew centralBundle first" >&2; exit 2; }

FILES=$(unzip -Z1 "$BUNDLE")
DEPLOYABLE=$(printf '%s\n' "$FILES" | grep -v '/$' | grep -vE '\.(asc|md5|sha1|sha256|sha512)$' || true)
problems=0

note() { printf '  %s\n' "$1"; problems=$((problems + 1)); }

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

# 2. Signature and both checksums for every deployable file. Derived from the bundle: a new
#    artifact type has to be added to check 1, and is then covered here.
echo "2. .asc, .md5 and .sha1 for every artifact"
while IFS= read -r f; do
    [ -n "$f" ] || continue
    for ext in asc md5 sha1; do
        printf '%s\n' "$FILES" | grep -qxF "$f.$ext" || note "missing: $f.$ext"
    done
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

# 4. Exactly the modules meant for release: none missing, none extra. A module that is in the
#    build but not in EXPECTED_MODULES stops the upload here instead of becoming part of an
#    immutable version nobody decided to ship.
echo "4. exactly the released modules: $EXPECTED_MODULES"
PRESENT=$(printf '%s\n' "$DEPLOYABLE" | sed -n 's#^dev/zilath/\([^/]*\)/.*#\1#p' | sort -u)
for m in $EXPECTED_MODULES; do
    printf '%s\n' "$PRESENT" | grep -qxF "$m" || note "missing module: $m"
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
    echo "OK — $COUNT artifacts, all of $VERSION, all signed and checksummed, from the released modules only."
    exit 0
fi
echo "$problems problem(s). Do not upload: nothing above is fixable after the fact."
exit 1
