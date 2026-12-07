# Shield CLI (Linux)

A secure, fast, and interactive command-line interface written in Go to manage your SSH servers and private keys. Shield currently supports Linux only.

Shield acts as a local encrypted vault for your infrastructure credentials. Instead of leaving private `.pem` or `id_rsa` files lying around in plaintext, Shield encrypts everything using **AES-GCM 256-bit** encryption. The master key is never stored in files; it is securely managed by your Operating System's native Keyring.

## Features

* **OS Keyring Integration:** Secure master key storage natively integrated with your OS (works flawlessly on Linux/KDE with kdewallet).
* **Military-Grade Encryption:** All host data, usernames, and private key contents are encrypted at rest using AES-GCM.
* **Interactive Prompts:** Beautiful and user-friendly terminal UI for adding resources, powered by `survey`.
* **Zero Plaintext Files:** Private keys are ingested into the encrypted vault, keeping your `~/.ssh/` directory clean and safe.

## Security Disclaimer & Project Status

Shield is currently in a BETA state. This is a passion project focused on improving developer productivity and personal credential organization. While it uses industry-standard encryption (AES-GCM 256-bit) and secure OS Keyring integration, please keep the following in mind:

* **Development Phase**: This tool is in early development. The architecture is simple by design and may undergo significant changes.

* **Use at Your Own Risk**: It has not been through a formal security audit. Do not use it to store critical high-stakes infrastructure keys without understanding the underlying code.

* **Beta Software**: You might encounter bugs. Always keep a secure, offline backup of your original private keys elsewhere while testing Shield.

* **Simplicity First**: Shield aims to be a lightweight productivity booster, not a replacement for enterprise-grade, audited HSM or multi-user vault solutions (like HashiCorp Vault).

I believe Shield is a strong candidate for enhancing your daily workflow.

## Installation

### Linux (user install)

The installer places `shield` and `shldd` in `~/.local/bin`, installs the
systemd user unit in `~/.config/systemd/user`, and enables the daemon without
requiring `sudo`. It downloads a versioned release archive and verifies its
SHA-256 checksum.

```bash
curl -fsSL https://raw.githubusercontent.com/dias-andre/shield/main/install.sh | sh
```

By default this installs version `0.2.0`. Select another release or paths with
options or environment variables:

```bash
curl -fsSL https://raw.githubusercontent.com/dias-andre/shield/main/install.sh \
  | sh -s -- --version 0.2.0 --bin-dir "$HOME/.local/bin"
```

Use `--no-start` to install without enabling the user service. To choose a
different repository or install directories, pass `--repo`, `--bin-dir`, and
`--systemd-dir`; equivalent `SHIELD_REPO`, `SHIELD_BIN_DIR`,
`SHIELD_SYSTEMD_DIR`, `SHIELD_VERSION`, and `SHIELD_START_SERVICE` environment
variables are also supported. After installation, run `shield setup`.

### Arch Linux (Native Package)

Arch Linux users can compile and install Shield directly using the provided `PKGBUILD`. This ensures the application is tracked by `pacman`.

```bash
git clone https://github.com/dias-andre/shield.git
cd shield

# If you placed the PKGBUILD inside a specific folder (e.g., packaging/), cd into it first.
# Then, compile and install:
makepkg -sic
```

### Pre-built Binaries

Download the latest release from the [Releases](https://github.com/dias-andre/shield/releases) page:

| Platform | Architecture | File |
|----------|--------------|------|
| Linux    | x86_64       | `shield_0.2.0_linux_amd64.tar.gz` |
| Linux    | ARM64        | `shield_0.2.0_linux_arm64.tar.gz` |

Extract and install:

```bash
tar -xzf shield_0.1.0_*.tar.gz
mv shield ~/.local/bin/
```

### Build from Source

Make sure you have [Go](https://go.dev/) installed:

```bash
git clone https://github.com/dias-andre/shield.git
cd shield
go build -o shield cmd/shield/main.go
go build -o shieldd cmd/shieldd/main.go
mv shield shieldd ~/.local/bin/
```

Shield is split into two binaries: the `shield` CLI and the `shieldd` daemon. The daemon holds the vault in memory and exposes it through a gRPC service on a local Unix socket, so start it before using commands that need it:

```bash
shieldd
```

## Quick Start

Initialize your vault (this generates a secure master key in your OS Keyring)

```bash
shield setup
```

Add a new server interactively:

```bash
shield add server
```

*Or via positional arguments:*

```bash
shield add server aws-prod ubuntu 10.0.0.5 ~/Downloads/ubuntu.pem
```

Connect with your server:

```bash
shield connect aws-prod
```

## Development

The gRPC contracts are in `proto/shield/v1/`. After changing them, regenerate the
Go code with `make proto` (requires `protoc`). Run the tests with `make test`.

## Roadmap

Shield is actively evolving. Here is what is planned for the future:

* **Export/Import Tools:** Safely export your vault data and keys for backups or migrate them to another
machine.

* **SCP Support:** Securely copy files to and from your servers using the CLI.

* **Ansible Integration:** Automatically generate dynamic Ansible inventories from your Shield vault.

## Contributing

Contributions, issues, and feature requests are welcome! Feel free to check the issues
page.
