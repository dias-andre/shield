# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

Shield is a Linux-only Go tool that keeps SSH credentials in a local encrypted vault.

## Commands

```bash
./build.sh                  # dev build: target/shldd (daemon) and target/cli (CLI)
make release                # static amd64/arm64 tarballs + sha256sums.txt in target/dist/
make proto                  # regenerate internal/gen from proto/ (needs protoc)
make test                   # go test -race ./...
go vet ./...
gofmt -l .
go test ./...
go test ./internal/migrations -run TestResetPreservesVaultAndKeyShareBackups -v   # single test
```

`setup-ssh.sh` starts a throwaway SSH server on port 2222 for trying `shield connect`. It needs podman and a `localhost/ssh-server:latest` image, which this repo does not provide.

### Running the daemon locally

The daemon (`shieldd`) must be running for almost every CLI command. Vault and snapshot paths follow `XDG_DATA_HOME`, the socket is `$XDG_RUNTIME_DIR/shield/shield.sock`, and the config is always `~/.config/shield/config.toml` (`XDG_CONFIG_HOME` is ignored).

- A dev daemon removes and takes over the socket of an installed one (`shield.service`).
- Changing the XDG paths isolates the vault file but **not** the Secret Service: test vaults leave `key-a/<vault id>` items in the real keyring. For an isolated keyring, run the daemon under `dbus-run-session` with `gnome-keyring-daemon --unlock --components=secrets` and a temporary `HOME`.

## Architecture

Two binaries: `cmd/shield` (CLI, commands in `internal/cli`) and `cmd/shieldd` (daemon). They talk gRPC over a Unix socket without TLS; access control is the socket's `0600` mode plus a peer UID check (`SO_PEERCRED`) in the listener (`internal/server/transport.go`).

Contracts live in `proto/shield/v1/`, one file per service: `HealthService` (ping), `VaultService` (inspect, initialize, reset, unlock, lock), `EntryService` (server entries, no secrets) and `CredentialService` (the only one returning private keys). Generated code in `internal/gen/` is committed; never edit it by hand. Incompatible contract changes go in a new `v2` package.

An operation that touches vault data spans three places: the `.proto` file, a method in `internal/server/*_service.go`, and a cobra command in `internal/cli`. The exception is `shield verify`, which reads the vault file directly without the daemon.

Handlers report failures as gRPC status codes (`NotFound`, `AlreadyExists`, `FailedPrecondition` for a locked or externally changed vault, `Unauthenticated` for a wrong PIN or key); the CLI's `readableErrors` interceptor shows only the message. Handlers that read or write entries take `Session.mu`, call `requireUnlocked()`, and copy key bytes into replies because auto-lock wipes the originals.

Tests for the services and CLI commands use `internal/server/servertest`, which serves a temporary vault on a real socket with `keystore/keystoretest`, so they never touch the Secret Service.

Layering is ports and adapters: interfaces in `internal/core/ports.go`, implementations in `internal/adapters`, orchestration in `internal/services`. Raw-format access, backup and restore are optional interfaces (`SupportRawVault`, etc.) that `VaultService` type-asserts on the storage port.

### Key management and vault format

- `internal/keystore` is the only code that talks to the OS keyring. Its helpers never overwrite an item; keep it that way, since backups depend on old keys.
- `internal/unlock.Manager` owns create, reset, unlock and mode changes; `internal/migrations` only reads formats older than 0.4.
- Unlock mode is `pin` or `keyring`. The CLI sends `SHIELD_UNLOCK_MODE` only when set. Unset means the `unlock.mode` config for new vaults and "keep the vault's mode" on unlock; a different explicit mode re-encrypts.
- `internal/vaultcrypto` has the derivation (Argon2id, then HKDF-SHA-512 with the key share) and the encryption suites. Suite IDs are stored on disk: never reuse one.
- Format 0.5.0 (`internal/vaultfile`) authenticates its header; each keyring vault uses its own item `key-a/<vault id>`.
- Format 0.4.0 is still opened and saved as 0.4.0, with `HMAC-SHA256(key-a, Argon2id(PIN, salt))` and the single shared `key-a` item. 0.3.x was PIN-only; older files use a legacy master key. Both migrate to 0.4.0, or straight to 0.5.0 when `pin` is requested.
- A `services.OpenVault` carries its own key and header. `Save` refuses if the file changed since it was read.
- The daemon starts locked and holds the open vault until `shield lock` or the `unlock_cache_minutes` timer. Unlock, reset and entry writes are serialized by `Session.mu`.
- Anything that replaces an existing vault must preserve the original file first.

The format version is independent of the app version (`internal/cli/root.go`, `Makefile`, `install.sh`) and of the `core.Shield*` constants written into snapshot headers.

## Known gaps

Check these before relying on the related behavior:

- Snapshots are never written: `Session.backupWorker` is never started. `LocalFileBackup` also writes `snapshot_*` files while listing and rotation only match `shield_*`.
- `shield verify` always reports bad permissions (`Mode().Type().Perm()` is always 0, and the CLI's `permissionsPass` starts as `false`).
- Of the config file, only `unlock_cache_minutes`, `unlock.*`, `crypto.suite`, `backup.max_keep` and `vault.storage_dir` (for `.init-state.json` only) are read.
- `shield connect` runs `ssh-add -D` afterwards, removing every key in the user's agent.
- The daemon binary is `shldd` in `Makefile`, `install.sh` and `shield.service`, but `shieldd` in the source directory, README and CLI messages.
- `PKGBUILD` still targets 0.1.0 and a root-level `main` package.
