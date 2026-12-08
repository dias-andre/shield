#!/usr/bin/env bash
# Verify a Shield release: its checksums, its signature, and (optionally) that
# the signing key belongs to the maintainer.
#
# Usage: scripts/verify-release.sh [options] [DIR]
#
#   DIR                    folder holding sha256sums.txt, sha256sums.txt.sig and
#                          the archives (default: target/dist)
#   --signers FILE         trusted keys (default: signing/allowed_signers)
#   --fingerprint SHA256:… also require exactly this signer fingerprint. Take it
#                          from a place the repository cannot change, such as
#                          your own notes or the maintainer's website
#   --github USER          also require the signer key to be registered on that
#                          GitHub account (reads api.github.com and github.com)
#   -h, --help
#
# Nothing is installed or uploaded. The only network use is --github.
set -euo pipefail

NAMESPACE=shield-release
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
SIGNERS="$ROOT/signing/allowed_signers"
DIR="$ROOT/target/dist"
WANT_FINGERPRINT=""
GITHUB_USER=""

usage() { sed -n '2,/^set -euo/p' "${BASH_SOURCE[0]}" | sed '$d;s/^# \{0,1\}//'; }
die() { echo "verify-release: $*" >&2; exit 1; }

while [ $# -gt 0 ]; do
    case "$1" in
        --signers) SIGNERS=${2:?--signers needs a file}; shift 2 ;;
        --fingerprint) WANT_FINGERPRINT=${2:?--fingerprint needs a value}; shift 2 ;;
        --github) GITHUB_USER=${2:?--github needs a user name}; shift 2 ;;
        -h|--help) usage; exit 0 ;;
        -*) die "unknown option: $1" ;;
        *) DIR=$1; shift ;;
    esac
done

for tool in ssh-keygen sha256sum; do
    command -v "$tool" >/dev/null 2>&1 || die "required command not found: $tool"
done
SUMS="$DIR/sha256sums.txt"
SIG="$DIR/sha256sums.txt.sig"
[ -f "$SUMS" ] || die "missing $SUMS"
[ -f "$SIG" ] || die "missing $SIG: this release is not signed"
[ -f "$SIGNERS" ] || die "missing trusted keys file: $SIGNERS"

TMP=$(mktemp -d "${TMPDIR:-/tmp}/shield-verify.XXXXXX")
trap 'rm -rf "$TMP"' EXIT HUP INT TERM

# 1. The signature must come from a key listed in the signers file.
principals=$(ssh-keygen -Y find-principals -f "$SIGNERS" -s "$SIG" 2>/dev/null) ||
    die "the checksums are signed by a key that is not in $SIGNERS"
principal=$(printf '%s\n' "$principals" | head -n 1)
result=$(ssh-keygen -Y verify -f "$SIGNERS" -I "$principal" -n "$NAMESPACE" -s "$SIG" < "$SUMS" 2>&1) ||
    die "invalid signature on sha256sums.txt: $result"
fingerprint=$(printf '%s\n' "$result" | sed -n 's/.* key \(SHA256:[^ ]*\).*/\1/p' | head -n 1)
[ -n "$fingerprint" ] || die "could not read the signer fingerprint from: $result"

# 2. The archives must match the signed checksums.
checked=$(cd "$DIR" && sha256sum --check --ignore-missing sha256sums.txt) ||
    { echo "$checked" >&2; die "checksum mismatch: do not use these files"; }
[ -n "$checked" ] || die "none of the files listed in sha256sums.txt is present in $DIR"

# 3. Optional proof that the key is the maintainer's.
if [ -n "$WANT_FINGERPRINT" ] && [ "$WANT_FINGERPRINT" != "$fingerprint" ]; then
    die "signer fingerprint is $fingerprint, expected $WANT_FINGERPRINT"
fi

github_has_key() {
    command -v curl >/dev/null 2>&1 || die "curl is required for --github"
    local n=0 line
    {
        curl --fail --silent --show-error --location "https://api.github.com/users/$GITHUB_USER/ssh_signing_keys" |
            grep -o '"key": *"[^"]*"' | sed 's/^"key": *"//; s/"$//'
        curl --fail --silent --show-error --location "https://github.com/$GITHUB_USER.keys"
    } > "$TMP/github.keys" || die "could not read the keys of GitHub user $GITHUB_USER"
    while IFS= read -r line; do
        [ -n "$line" ] || continue
        printf '%s\n' "$line" > "$TMP/key.$n.pub"
        if [ "$(ssh-keygen -lf "$TMP/key.$n.pub" 2>/dev/null | awk '{print $2}')" = "$fingerprint" ]; then
            return 0
        fi
        n=$((n + 1))
    done < "$TMP/github.keys"
    return 1
}
if [ -n "$GITHUB_USER" ]; then
    github_has_key || die "key $fingerprint is not registered on GitHub user $GITHUB_USER"
fi

echo "$checked"
echo
echo "Signature OK  signer: $principal"
echo "Fingerprint   $fingerprint"
[ -z "$WANT_FINGERPRINT" ] || echo "Fingerprint matches the one you expected."
[ -z "$GITHUB_USER" ] || echo "Key is registered on GitHub user $GITHUB_USER."
if [ -z "$WANT_FINGERPRINT" ] && [ -z "$GITHUB_USER" ]; then
    echo "Note: this only shows the release matches the keys in $SIGNERS."
    echo "      Use --fingerprint or --github to prove the key is the maintainer's."
fi
