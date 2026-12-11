#!/usr/bin/env bash
# Build a Shield release and sign it with your SSH key. Nothing is uploaded: the
# result is left in target/dist for you to review and publish yourself.
#
# Usage: scripts/release.sh --key PRIVATE_KEY [options]
#        scripts/release.sh --register-key PUBLIC_KEY [--principal NAME]
#
#   --key FILE          SSH private key that signs the release
#                       (or set SHIELD_SIGNING_KEY)
#   --signers FILE      trusted keys (default: signing/allowed_signers)
#   --skip-build        sign what is already in target/dist
#   --allow-dirty       build from a working tree with uncommitted changes
#   --register-key FILE add a public key to the trusted signers, after showing
#                       its fingerprint and asking you to confirm
#   --principal NAME    name stored with a registered key (default: dias-andre)
#   -h, --help
#
# What it does, in order:
#   1. checks that the key is already listed in the trusted signers
#   2. runs `make release` (static linux archives + sha256sums.txt)
#   3. signs sha256sums.txt, which covers every archive, into sha256sums.txt.sig
#   4. verifies its own signature with scripts/verify-release.sh
#
# Setting up your key, once:
#   ssh-keygen -t ed25519 -f ~/.ssh/shield_release -C "shield release"
#   scripts/release.sh --register-key ~/.ssh/shield_release.pub
#   git add signing/allowed_signers && git commit
#   and add the same public key to GitHub (Settings > SSH and GPG keys > New SSH
#   key > Key type: Signing Key) so anyone can check it against your account.
set -euo pipefail

NAMESPACE=shield-release
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
SIGNERS="$ROOT/signing/allowed_signers"
KEY=${SHIELD_SIGNING_KEY:-}
PRINCIPAL=dias-andre
REGISTER=""
BUILD=1
ALLOW_DIRTY=0

usage() { sed -n '2,/^set -euo/p' "${BASH_SOURCE[0]}" | sed '$d;s/^# \{0,1\}//'; }
die() { echo "release: $*" >&2; exit 1; }

while [ $# -gt 0 ]; do
    case "$1" in
        --key) KEY=${2:?--key needs a file}; shift 2 ;;
        --signers) SIGNERS=${2:?--signers needs a file}; shift 2 ;;
        --skip-build) BUILD=0; shift ;;
        --allow-dirty) ALLOW_DIRTY=1; shift ;;
        --register-key) REGISTER=${2:?--register-key needs a public key file}; shift 2 ;;
        --principal) PRINCIPAL=${2:?--principal needs a name}; shift 2 ;;
        -h|--help) usage; exit 0 ;;
        *) die "unknown option: $1" ;;
    esac
done

command -v ssh-keygen >/dev/null 2>&1 || die "required command not found: ssh-keygen"

# fingerprint of a public key file
fingerprint_of() { ssh-keygen -lf "$1" | awk '{print $2}'; }

# fingerprints of every key in the signers file, one per line
signer_fingerprints() {
    [ -f "$SIGNERS" ] || return 0
    local tmp line
    tmp=$(mktemp "${TMPDIR:-/tmp}/shield-signer.XXXXXX")
    while IFS= read -r line; do
        case "$line" in ''|'#'*) continue ;; esac
        printf '%s\n' "$line" | awk '{
            for (i = 1; i < NF; i++) if ($i ~ /^(ssh-|ecdsa-|sk-)/) { print $i, $(i + 1); exit }
        }' > "$tmp"
        [ -s "$tmp" ] && fingerprint_of "$tmp"
    done < "$SIGNERS"
    rm -f "$tmp"
}

if [ -n "$REGISTER" ]; then
    [ -f "$REGISTER" ] || die "no such file: $REGISTER"
    # The signers file is committed, and ssh-keygen -l also accepts private keys:
    # take nothing but a single OpenSSH public key line.
    if grep -q 'PRIVATE KEY' "$REGISTER"; then
        die "$REGISTER is a private key. Register the public one: ${REGISTER}.pub"
    fi
    key_line=$(grep -vE '^[[:space:]]*(#|$)' "$REGISTER" || true)
    [ "$(printf '%s\n' "$key_line" | wc -l)" -eq 1 ] || die "$REGISTER must hold exactly one public key"
    case "$key_line" in
        ssh-*' '*|ecdsa-*' '*|sk-*' '*) ;;
        *) die "$REGISTER is not an OpenSSH public key" ;;
    esac
    fp=$(fingerprint_of "$REGISTER") || die "$REGISTER is not a public key"
    if signer_fingerprints | grep -qxF "$fp"; then
        echo "$fp is already trusted in $SIGNERS"
        exit 0
    fi
    echo "Key file:    $REGISTER"
    echo "Fingerprint: $fp"
    echo "Principal:   $PRINCIPAL"
    printf 'Trust this key to sign Shield releases? [y/N] '
    read -r answer || answer=n
    case "$answer" in y|Y|yes) ;; *) die "not registered" ;; esac
    type_and_key=$(printf '%s\n' "$key_line" | awk '{print $1, $2}')
    mkdir -p "$(dirname "$SIGNERS")"
    printf '%s namespaces="%s" %s\n' "$PRINCIPAL" "$NAMESPACE" "$type_and_key" >> "$SIGNERS"
    echo "Added to $SIGNERS. Commit it, and add the key to your GitHub account as a Signing Key."
    exit 0
fi

[ -n "$KEY" ] || die "no signing key: pass --key FILE or set SHIELD_SIGNING_KEY"
[ -f "$KEY" ] || die "no such key file: $KEY"
fp=$(fingerprint_of "$KEY") || die "cannot read the public part of $KEY (is it an SSH private key?)"
signer_fingerprints | grep -qxF "$fp" ||
    die "key $fp is not in $SIGNERS. Register it first:
  scripts/release.sh --register-key ${KEY}.pub"

cd "$ROOT"
for tool in go make tar sha256sum; do
    command -v "$tool" >/dev/null 2>&1 || die "required command not found: $tool"
done
if [ "$ALLOW_DIRTY" != 1 ] && [ "$BUILD" = 1 ] && [ -n "$(git status --porcelain 2>/dev/null)" ]; then
    die "the working tree has uncommitted changes; commit them or pass --allow-dirty"
fi

VERSION=$(sed -n 's/^VERSION=//p' Makefile | head -n 1)
[ -n "$VERSION" ] || die "cannot read VERSION from the Makefile"
DIST="$ROOT/target/dist"
echo "Release $VERSION  commit $(git rev-parse --short HEAD 2>/dev/null || echo unknown)"
echo "Signing key  $fp"

if [ "$BUILD" = 1 ]; then
    mkdir -p "$ROOT/target"
    make release > "$ROOT/target/release-build.log" 2>&1 || {
        tail -n 20 "$ROOT/target/release-build.log" >&2
        die "make release failed (full log: target/release-build.log)"
    }
fi
[ -f "$DIST/sha256sums.txt" ] || die "missing $DIST/sha256sums.txt"
grep -q "_${VERSION}_" "$DIST/sha256sums.txt" || die "sha256sums.txt has no archive for version $VERSION"

rm -f "$DIST/sha256sums.txt.sig"
ssh-keygen -Y sign -f "$KEY" -n "$NAMESPACE" "$DIST/sha256sums.txt" > /dev/null
[ -f "$DIST/sha256sums.txt.sig" ] || die "signing did not produce sha256sums.txt.sig"

"$ROOT/scripts/verify-release.sh" --signers "$SIGNERS" --fingerprint "$fp" "$DIST"

cat <<EOM

Release $VERSION is ready in target/dist and signed. Nothing was uploaded.
When you are ready to publish it yourself, for example:
  git tag v$VERSION && git push origin v$VERSION
  gh release create v$VERSION target/dist/*.tar.gz target/dist/sha256sums.txt target/dist/sha256sums.txt.sig
EOM
