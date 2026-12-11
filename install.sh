#!/bin/sh

set -eu

DEFAULT_REPO="dias-andre/shield"
DEFAULT_VERSION="0.2.0"
REPO=${SHIELD_REPO:-$DEFAULT_REPO}
VERSION=${SHIELD_VERSION:-$DEFAULT_VERSION}
BIN_DIR=${SHIELD_BIN_DIR:-"${HOME:?HOME must be set}/.local/bin"}
SYSTEMD_DIR=${SHIELD_SYSTEMD_DIR:-"${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"}
START_SERVICE=${SHIELD_START_SERVICE:-1}
LIST_VERSIONS=0

usage() {
    cat <<'EOF'
Install Shield in the current user's home directory.

Usage: install.sh [options]

Options:
  --repo OWNER/REPOSITORY  GitHub repository (default: dias-andre/shield)
  --version VERSION        Release version, e.g. 0.1.0 (default: 0.2.0). A leading
                           "v" is optional: tags are tried as vVERSION, then VERSION
  --list-versions          Print the published release tags and exit
  --bin-dir DIR            Binary directory (default: ~/.local/bin)
  --systemd-dir DIR        User unit directory (default: ~/.config/systemd/user)
  --no-start               Install the unit without enabling or starting it
  -h, --help               Show this help

Environment equivalents: SHIELD_REPO, SHIELD_VERSION, SHIELD_BIN_DIR,
SHIELD_SYSTEMD_DIR, SHIELD_START_SERVICE (0 or 1).

Releases from before the daemon existed contain only the shield binary: those
are installed without the systemd unit.
EOF
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --repo) REPO=${2:?--repo requires a value}; shift 2 ;;
        --version) VERSION=${2:?--version requires a value}; shift 2 ;;
        --bin-dir) BIN_DIR=${2:?--bin-dir requires a value}; shift 2 ;;
        --systemd-dir) SYSTEMD_DIR=${2:?--systemd-dir requires a value}; shift 2 ;;
        --list-versions) LIST_VERSIONS=1; shift ;;
        --no-start) START_SERVICE=0; shift ;;
        -h|--help) usage; exit 0 ;;
        *) echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
    esac
done

case "$REPO" in
    */* ) ;;
    * ) echo "Repository must be OWNER/REPOSITORY: $REPO" >&2; exit 2 ;;
esac
VERSION=${VERSION#v}
case "$VERSION" in
    *[!A-Za-z0-9._-]*|'') echo "Invalid release version: $VERSION" >&2; exit 2 ;;
esac

if [ "$LIST_VERSIONS" = 1 ]; then
    command -v curl >/dev/null 2>&1 || { echo "Required command not found: curl" >&2; exit 1; }
    releases=$(curl --fail --location --silent --show-error \
        "https://api.github.com/repos/${REPO}/releases?per_page=100") || {
        echo "Could not list the releases of $REPO." >&2
        exit 1
    }
    printf '%s\n' "$releases" | grep -o '"tag_name": *"[^"]*"' | sed 's/.*: *"//; s/"$//'
    exit 0
fi
case "$BIN_DIR$SYSTEMD_DIR" in
    *' '*) echo "Install paths containing spaces are not supported by the systemd unit." >&2; exit 2 ;;
esac

if [ "$(uname -s)" != Linux ]; then
    echo "Shield's user service installer currently supports Linux only." >&2
    exit 1
fi

ARCH=$(uname -m)
case "$ARCH" in
    x86_64|amd64) GOARCH=amd64 ;;
    aarch64|arm64) GOARCH=arm64 ;;
    *) echo "Unsupported architecture: $ARCH" >&2; exit 1 ;;
esac

for command in curl tar awk install mktemp sha256sum; do
    command -v "$command" >/dev/null 2>&1 || {
        echo "Required command not found: $command" >&2
        exit 1
    }
done
if [ "$START_SERVICE" = 1 ]; then
    command -v systemctl >/dev/null 2>&1 || {
        echo "systemctl is required to enable the user service; use --no-start to skip." >&2
        exit 1
    }
fi

ARCHIVE="shield_${VERSION}_linux_${GOARCH}.tar.gz"
TMP_DIR=$(mktemp -d "${TMPDIR:-/tmp}/shield-install.XXXXXX")
trap 'rm -rf "$TMP_DIR"' EXIT HUP INT TERM

echo "Downloading Shield ${VERSION} for Linux/${GOARCH}..."
missing_release() {
    echo "Could not download Shield ${VERSION} for linux/${GOARCH} from $REPO." >&2
    echo "Run with --list-versions to see the published releases." >&2
    exit 1
}
# Releases from 0.2.0 on are tagged vX.Y.Z; older ones (0.1.0) have no "v".
TAG=""
for candidate in "v${VERSION}" "${VERSION}"; do
    if curl --fail --location --silent --show-error \
        "https://github.com/${REPO}/releases/download/${candidate}/${ARCHIVE}" \
        -o "$TMP_DIR/$ARCHIVE" 2>/dev/null; then
        TAG=$candidate
        break
    fi
done
[ -n "$TAG" ] || missing_release
BASE_URL="https://github.com/${REPO}/releases/download/${TAG}"
UNIT_URL="https://raw.githubusercontent.com/${REPO}/${TAG}/shield.service"
curl --fail --location --silent --show-error "$BASE_URL/sha256sums.txt" -o "$TMP_DIR/sha256sums.txt" || missing_release
EXPECTED_SUM=$(awk -v file="$ARCHIVE" '$2 == file { print $1; exit }' "$TMP_DIR/sha256sums.txt")
if [ -z "$EXPECTED_SUM" ]; then
    echo "No checksum found for $ARCHIVE in the release." >&2
    exit 1
fi
printf '%s  %s\n' "$EXPECTED_SUM" "$TMP_DIR/$ARCHIVE" | sha256sum --check --status || {
    echo "Checksum verification failed for $ARCHIVE." >&2
    exit 1
}

mkdir -p "$TMP_DIR/unpacked" "$BIN_DIR"
tar -xzf "$TMP_DIR/$ARCHIVE" -C "$TMP_DIR/unpacked"
[ -f "$TMP_DIR/unpacked/shield" ] || {
    echo "The release archive must contain shield." >&2
    exit 1
}
# Releases from before the daemon existed ship only the CLI.
HAS_DAEMON=0
[ -f "$TMP_DIR/unpacked/shieldd" ] && HAS_DAEMON=1
if [ "$HAS_DAEMON" = 1 ] && [ "$START_SERVICE" = 1 ]; then
    command -v systemctl >/dev/null 2>&1 || {
        echo "systemctl is required to enable the user service; use --no-start to skip." >&2
        exit 1
    }
fi
install -m 0755 "$TMP_DIR/unpacked/shield" "$BIN_DIR/shield"

if [ "$HAS_DAEMON" = 1 ]; then
    install -m 0755 "$TMP_DIR/unpacked/shieldd" "$BIN_DIR/shieldd"

    echo "Installing the systemd user unit..."
    mkdir -p "$SYSTEMD_DIR"
    curl --fail --location --silent --show-error "$UNIT_URL" -o "$TMP_DIR/shield.service" || {
        echo "Could not download the systemd unit for ${VERSION} ($UNIT_URL)." >&2
        exit 1
    }
    awk -v bindir="$BIN_DIR" '
        /^ExecStart=@SHIELD_BIN_DIR@\/shieldd$/ { print "ExecStart=" bindir "/shieldd"; next }
        { print }
    ' \
        "$TMP_DIR/shield.service" > "$TMP_DIR/shield.service.installed"
    install -m 0644 "$TMP_DIR/shield.service.installed" "$SYSTEMD_DIR/shield.service"

    if [ "$START_SERVICE" = 1 ]; then
        echo "Enabling and starting the Shield user service..."
        systemctl --user daemon-reload
        systemctl --user enable --now shield.service
    fi
else
    echo "Shield ${VERSION} predates the daemon: installed the CLI only, without a systemd unit."
fi

case ":${PATH:-}:" in
    *":$BIN_DIR:"*) ;;
    *) echo "Add $BIN_DIR to PATH to run 'shield' from your shell." ;;
esac
if [ "$HAS_DAEMON" = 1 ]; then
    echo "Shield ${VERSION} installed in $BIN_DIR. Run: shield setup"
else
    echo "Shield ${VERSION} installed in $BIN_DIR."
fi
