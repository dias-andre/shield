# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- `shield export vault FILE`: a copy re-encrypted to `pin` mode that opens on
  another machine (`--raw` copies the file as it is). Adds the `ExportVault` RPC.
- `shield backup create|list|restore`, with an automatic backup before every
  change.
- `SHIELD_VAULT_PATH`, read by the daemon, to select the vault file it serves.
- Minimum length for new PINs: 8 characters, or 15 when the PIN is the only
  protection.
- Unlock modes `pin` and `keyring`, chosen with `SHIELD_UNLOCK_MODE` or
  `unlock.mode` in `config.toml`.
- Vault format 0.5.0 with an authenticated header, stored Argon2id parameters and
  selectable encryption suites, including a hybrid with ML-KEM-1024.

- The JSON inside the vault now carries a `schema_version`. Vaults written
  without it are read as the legacy schema and are upgraded the next time they
  are saved; a vault from a newer schema is refused instead of being rewritten.
- `scripts/release.sh` builds the release archives and signs their checksums
  with an SSH key; `scripts/verify-release.sh` checks a release, optionally
  against an expected fingerprint or a GitHub account. `signing/allowed_signers`
  lists the trusted keys.
- `install.sh --list-versions`, and a clear error when the requested version is
  not published.
- `shield export entries` writes the servers as JSON or an ssh config without
  secrets; `--include-keys --dir` also writes the private keys as plaintext
  files into a new directory, after confirmation.

### Fixed

- The Arch Linux package installs the daemon and its systemd user unit along with
  the CLI.
- `install.sh` can install releases that predate the daemon (such as `0.1.0`):
  it installs only the CLI instead of failing.
- Resetting no longer replaces the key of an existing vault or writes it to disk.
- A vault file replaced while unlocked is no longer overwritten with a stale key.
- `shield unlock` now checks the PIN even when the vault is already unlocked.
- The daemon no longer crashes when D-Bus is unavailable or `config.toml` is
  invalid.

### Changed

- **Breaking:** `shield unlock` migrates older vaults to format 0.5.0, which
  older releases cannot read. The old file is kept as a backup.
- `vault.storage_dir` and `backup.dir` in `config.toml` are now honoured.

- **Breaking:** the CLI and daemon now communicate through gRPC instead of
  `net/rpc`. Upgrade both binaries together and restart the daemon.
- Building from source requires Go 1.26 or newer.

## [0.1.0] - 2026-07-23

### Added

- **In-Memory SSH Agent Integration:** Securely injects decrypted private keys directly into `ssh-agent`.
- **OS Keyring Master Key:** Native integration with Secret Service API / Keychain.
- **AES-256-GCM Vault:** Military-grade encryption for all host data and private keys.
- **Interactive Prompts:** Built-in terminal UI to add and manage servers (`shield add server`).
- **Arch Linux Support:** Native `PKGBUILD` for smooth installation via `makepkg`.
- **Makefile:** Cross-compilation support for Linux and macOS (amd64 and arm64).
