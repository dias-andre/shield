# Maintainer: André Dias <diaso.andre@outlook.com>

pkgname=shield-cli
pkgver=0.2.0
pkgrel=1
pkgdesc="Secure SSH credential management with Zero Plaintext Files"
arch=('x86_64' 'aarch64')
url="https://github.com/dias-andre/shield"
license=('GPL-3.0-or-later')
depends=('glibc' 'openssh')
optdepends=('org.freedesktop.secrets: key storage for the default keyring unlock mode')
makedepends=('go>=1.26')
install="${pkgname}.install"
source=("${pkgname}-${pkgver}.tar.gz::${url}/archive/refs/tags/v${pkgver}.tar.gz")
# Fill in with updpkgsums once the tag is published.
sha256sums=('0000000000000000000000000000000000000000000000000000000000000000')

build() {
  cd "shield-${pkgver}"

  export CGO_CPPFLAGS="${CPPFLAGS}"
  export CGO_CFLAGS="${CFLAGS}"
  export CGO_CXXFLAGS="${CXXFLAGS}"
  export CGO_LDFLAGS="${LDFLAGS}"
  export GOFLAGS="-buildmode=pie -trimpath -mod=readonly -modcacherw"

  go build -o build/ ./cmd/shield ./cmd/shieldd
}

package() {
  cd "shield-${pkgver}"

  install -Dm755 build/shield "$pkgdir/usr/bin/shield"
  install -Dm755 build/shieldd "$pkgdir/usr/bin/shieldd"

  sed 's|@SHIELD_BIN_DIR@|/usr/bin|' shield.service > build/shield.service
  install -Dm644 build/shield.service "$pkgdir/usr/lib/systemd/user/shield.service"
}
