# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

Shield is a Linux-only Go tool that keeps SSH credentials in a local encrypted vault.

## Commands

```bash
./build.sh                  # dev build: target/shieldd (daemon) and target/cli (CLI)
make release                # static amd64/arm64 tarballs + sha256sums.txt in target/dist/
make proto                  # regenerate internal/gen from proto/ (needs protoc)
make test                   # go test -race ./...
go vet ./...
gofmt -l .
go test ./...
go test ./internal/migrations -run TestResetPreservesVaultAndKeyShareBackups -v   # single test
```

`setup-ssh.sh` starts a throwaway SSH server on port 2222 for trying `shield ssh`. It needs podman and a `localhost/ssh-server:latest` image: build it from `testing/ssh-server/Dockerfile` (`podman build -t localhost/ssh-server testing/ssh-server`), which also accepts password login (`sshuser` / `shieldpassword`).

### Running the daemon locally

The daemon (`shieldd`) must be running for almost every CLI command. The vault is the daemon's `SHIELD_VAULT_PATH`, else `vault.storage_dir`, else under `XDG_DATA_HOME`. Config files written by earlier releases set `storage_dir`, so set `SHIELD_VAULT_PATH` on the dev daemon to keep it off the real vault. The socket is `$XDG_RUNTIME_DIR/shield/shield.sock`, and the config is always `~/.config/shield/config.toml` (`XDG_CONFIG_HOME` is ignored).

- A dev daemon removes and takes over the socket of an installed one (`shield.service`).
- Changing the XDG paths isolates the vault file but **not** the Secret Service: test vaults leave `key-a/<vault id>` items in the real keyring. For an isolated keyring, run the daemon under `dbus-run-session` with `gnome-keyring-daemon --unlock --components=secrets` and a temporary `HOME`.

## Architecture

Two binaries: `cmd/shield` (CLI, commands in `internal/cli`) and `cmd/shieldd` (daemon). They talk gRPC over a Unix socket without TLS; access control is the socket's `0600` mode plus a peer UID check (`SO_PEERCRED`) in the listener (`internal/server/transport.go`).

Contracts live in `proto/shield/v1/`, one file per service: `HealthService` (ping), `VaultService` (inspect, initialize, reset, unlock, lock), `BackupService` (create, list, restore), `EntryService` (server entries, no secrets), `CredentialService` (the only one returning private keys) and `AgentService` (ssh agents). Generated code in `internal/gen/` is committed; never edit it by hand. Incompatible contract changes go in a new `v2` package.

The daemon serves a single vault through one `server.Session`. Only the daemon chooses its path: the CLI must not read `SHIELD_VAULT_PATH` or send a location. Vault paths and format versions never go to clients: replies say only that a backup was kept, anything that reads the file (`VerifyVault`, raw export) runs in the daemon, and the `hideLocations` interceptor replaces error messages that name a vault or backup directory. Log such details with `slog.Debug`, shown only by daemons built with `-tags debug` (as `build.sh` does).

An operation that touches vault data spans three places: the `.proto` file, a method in `internal/server/*_service.go`, and a cobra command in `internal/cli`.

Handlers report failures as gRPC status codes (`NotFound`, `AlreadyExists`, `FailedPrecondition` for a locked or externally changed vault, `Unauthenticated` for a wrong PIN or key); the CLI's `readableErrors` interceptor shows only the message. Handlers that read or write entries take `Session.mu`, call `requireUnlocked()`, and copy key bytes into replies because auto-lock wipes the originals.

Tests for the services and CLI commands use `internal/server/servertest`, which serves a temporary vault on a real socket with `keystore/keystoretest`, so they never touch the Secret Service.

Layering is ports and adapters: interfaces in `internal/core/ports.go`, implementations in `internal/adapters`, orchestration in `internal/services`. Reading the version header is an optional interface (`SupportRawVault`) that `VaultService` type-asserts on the storage port.

`shield ssh` never receives the private key. `AgentService.OpenAgent` makes the daemon serve an ssh agent holding only that key, on a socket in a new `agent-*` directory next to its own, and the CLI points `ssh` at it. The agent accepts only the calling process and its descendants (`SO_PEERCRED` PID, then the parent chain in `/proc`). The agent lives as long as the gRPC stream (so a killed CLI closes it) and locking, auto-lock, reset, restore and shutdown close all of them. The user's own ssh agent is never touched.

`shield export entries` (`internal/cli/export_entries.go`) uses only existing RPCs (`ListEntries`, `GetCredentials`), so it adds no contract. Key files are named from the entry name reduced to `[A-Za-z0-9._-]` and opened with `O_EXCL`, and ssh-config values are checked against an allow-list: entry names come from the user and must never reach a path or an ssh option unfiltered.

### Key management and vault format

- `internal/keystore` is the only code that talks to the OS keyring. Its helpers never overwrite an item; keep it that way, since backups depend on old keys.
- `internal/unlock.Manager` owns create, reset, unlock, migration, mode changes and restore. `internal/migrations` only reads old formats; everything is written as 0.5.0.
- Unlock mode is `pin` or `keyring`. The CLI sends `SHIELD_UNLOCK_MODE` only when set. Unset means `setup` asks (preselecting the `unlock.mode` config) and "keep the vault's mode" on unlock; a different explicit mode re-encrypts.
- `internal/vaultcrypto` has the derivation (Argon2id, then HKDF-SHA-512 with the key share) and the encryption suites. Suite IDs are stored on disk: never reuse one.
- Format 0.5.0 (`internal/vaultfile`) authenticates its header; each keyring vault uses its own item `key-a/<vault id>`.
- Unlock migrates unversioned, 0.1-0.2 (legacy master key), 0.3 (PIN only) and 0.4 (shared `key-a`) vaults, keeping their protection unless a mode is requested.
- `core.ValidatePIN` applies only to newly chosen PINs and to PINs becoming the sole protection. Existing short PINs must keep opening.
- `internal/backup` copies the encrypted file. Only `auto` copies are rotated.
- A `services.OpenVault` carries its own key and header. `Save` refuses if the file changed since it was read.
- Creating or resetting a vault leaves it locked (`Session.replaceWith`): only unlock keeps a key in memory.
- The daemon starts locked and holds the open vault until `shield lock` or the `unlock_cache_minutes` timer. Unlock, reset and entry writes are serialized by `Session.mu`.
- Anything that replaces an existing vault must preserve the original file first.

- The JSON sealed inside the file has its own `schema_version` (`core.CurrentSchemaVersion`), independent of the file format. Read and write it only through `internal/schema`: `Decode` upgrades older documents (an absent field is schema 0, kept as a frozen, unexported legacy type in `schema/legacy.go`) and refuses newer ones with `ErrUnsupportedSchema`; `Encode` always stamps the current version. Unlocking never rewrites the file; the upgrade is saved with the next change. To add a schema version follow the steps in the `internal/schema` package doc, and raise the file format version too when an older release would drop data on save.

`shield export vault` asks the daemon (`VaultService.ExportVault` → `unlock.Manager.Export`) to seal the open vault again in `pin` mode with a new vault ID and PIN; the original file and keyring items are untouched. `--raw` returns the file as it is.

The format version is independent of the app version (`internal/cli/root.go`, `Makefile`, `install.sh`).

Releases are signed with `scripts/release.sh` (SSH signature over `sha256sums.txt`, namespace `shield-release`, keys in `signing/allowed_signers`) and checked with `scripts/verify-release.sh`. Neither uploads anything.

## Known gaps

Check these before relying on the related behavior:

- `vault_load_mode`, `keyring_timeout_seconds` and `backup.thread_limit` in the config file are not used.
