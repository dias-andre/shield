# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- `shieldd`, a daemon that holds the unlocked vault and serves the CLI over gRPC
  on a local Unix socket, with a systemd user unit.
- `shield export vault FILE`: a copy re-encrypted to `pin` mode that opens on
  another machine (`--raw` copies the file as it is). Adds the `ExportVault` RPC.
- `shield backup create|list|restore`, with an automatic backup before every
  change.
- `SHIELD_VAULT_PATH`, set on the daemon, to choose the vault file it serves. The
  CLI cannot select another one and is not told the location or format version.
- Minimum length for new PINs: 8 characters, or 15 when the PIN is the only
  protection.
- Unlock modes `pin` and `keyring`. `shield setup` explains both and asks which
  to use, unless `SHIELD_UNLOCK_MODE` is set.
- Vault format 0.5.0 with an authenticated header, stored Argon2id parameters and
  selectable encryption suites, including a hybrid with ML-KEM-1024.
- The JSON inside the vault now carries a `schema_version`. Vaults written
  without it are read as the legacy schema and are upgraded the next time they
  are saved; a vault from a newer schema is refused instead of being rewritten.
- `scripts/release.sh` builds the release archives and signs their checksums
  with an SSH key; `scripts/verify-release.sh` checks a release, optionally
  against an expected fingerprint or a GitHub account. `signing/allowed_signers`
  lists the trusted keys.
- `shield scp` copies files using the key of a saved server (`name:path`), and
  `shield ssh-exec NAME COMMAND...` runs any command, such as `rsync`, with the same
  temporary agent. No new RPC: both use `OpenAgent`.
- `install.sh --list-versions`, and a clear error when the requested version is
  not published.
- `shield export entries` writes the servers as JSON or an ssh config without
  secrets; `--include-keys --dir` also writes the private keys as plaintext
  files into a new directory, after confirmation.

### Fixed

- Connecting no longer removes every key from your `ssh-agent`. The daemon now
  serves the key through a temporary agent that holds only that key, so the
  private key never reaches the CLI and a running `ssh-agent` is not required.
  Only the `shield` process that asked for the agent, and the processes it
  starts, can connect to it. Adds the `OpenAgent` RPC.
- `install.sh` can install releases that predate the daemon (such as `0.1.0`):
  it installs only the CLI instead of failing.
- Resetting no longer replaces the key of an existing vault or writes it to disk.
- A vault file replaced while unlocked is no longer overwritten with a stale key.
- `shield unlock` now checks the PIN even when the vault is already unlocked.
- The daemon no longer crashes when D-Bus is unavailable or `config.toml` is
  invalid.

### Changed

- Release tags now use the `v` prefix (`v0.2.0`), as Go modules expect, so that
  `go install github.com/dias-andre/shield/cmd/shield@latest` resolves releases.
  Archive names and `VERSION` stay without it. `install.sh` accepts `--version`
  with or without the `v` and falls back to the bare tag for `0.1.0`; the
  PKGBUILD fetches the `v` tag.
- **Breaking:** `shield unlock` migrates older vaults to format 0.5.0, which
  older releases cannot read. The old file is kept as a backup.
- `vault.storage_dir` and `backup.dir` in `config.toml` are now honoured.
- `shield setup` leaves the vault locked; run `shield unlock` to confirm the PIN.
- **Breaking:** vault commands now need the `shieldd` daemon running.
- The Arch Linux package also installs the daemon and its systemd user unit.
- Building from source requires Go 1.26.12 or newer.
- `shield connect <name>` is now `shield ssh <name>`.

### Deprecated

- `shield connect`: it still works, but prints a warning and is no longer listed
  in the help. Use `shield ssh`.

### Removed

- macOS support. Shield now supports Linux only.

## [0.1.0] - 2026-07-23

### Added

- **In-Memory SSH Agent Integration:** Securely injects decrypted private keys directly into `ssh-agent`.
- **OS Keyring Master Key:** Native integration with Secret Service API / Keychain.
- **AES-256-GCM Vault:** Military-grade encryption for all host data and private keys.
- **Interactive Prompts:** Built-in terminal UI to add and manage servers (`shield add server`).
- **Arch Linux Support:** Native `PKGBUILD` for smooth installation via `makepkg`.
- **Makefile:** Cross-compilation support for Linux and macOS (amd64 and arm64).
