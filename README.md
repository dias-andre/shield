# Shield CLI (Linux)

A secure, fast, and interactive command-line interface written in Go to manage your SSH servers and private keys. Shield currently supports Linux only.

Shield acts as a local encrypted vault for your infrastructure credentials. Instead of leaving private `.pem` or `id_rsa` files lying around in plaintext, Shield keeps them in one encrypted file, opened with your PIN and, by default, a key held in your system keyring.

## Features

* **Configurable unlocking:** PIN plus a key in the Secret Service, or a PIN alone.
* **Authenticated encryption:** All host data, usernames, and private key contents are encrypted at rest with AES-256-GCM, by default in a hybrid with ML-KEM-1024.
* **Interactive Prompts:** Beautiful and user-friendly terminal UI for adding resources, powered by `survey`.
* **Zero Plaintext Files:** Private keys are ingested into the encrypted vault, keeping your `~/.ssh/` directory clean and safe.

## Security Disclaimer & Project Status

Shield is currently in a BETA state. This is a passion project focused on improving developer productivity and personal credential organization. While it uses standard primitives (Argon2id, AES-256-GCM and ML-KEM-1024) and OS keyring integration, please keep the following in mind:

* **Development Phase**: This tool is in early development. The architecture is simple by design and may undergo significant changes.

* **Use at Your Own Risk**: It has not been through a formal security audit. Do not use it to store critical high-stakes infrastructure keys without understanding the underlying code.

* **Beta Software**: You might encounter bugs. Always keep a secure, offline backup of your original private keys elsewhere while testing Shield.

* **Simplicity First**: Shield aims to be a lightweight productivity booster, not a replacement for enterprise-grade, audited HSM or multi-user vault solutions (like HashiCorp Vault).

I believe Shield is a strong candidate for enhancing your daily workflow.

## Installation

Pick one method. Arch Linux users should prefer the package; everyone else can use
the install script, a pre-built binary or a source build. If you did not install
through an Arch package manager, see [Verifying a release](#verifying-a-release).

### Arch Linux (pacman, makepkg, AUR helpers)

Arch Linux users can compile and install Shield directly using the provided
`PKGBUILD`. This ensures the application is tracked by `pacman`. The `PKGBUILD`
builds from the source archive of the release tag and checks it against the
SHA-256 in the file, so you do not need the signature steps below.

```bash
git clone https://github.com/dias-andre/shield.git
cd shield

makepkg -sic

# The package installs the CLI, the daemon and its systemd user unit
systemctl --user enable --now shield.service
```

### Install script (any Linux distribution)

The installer places `shield` and `shieldd` in `~/.local/bin`, installs the
systemd user unit in `~/.config/systemd/user`, and enables the daemon without
requiring `sudo`. It downloads a versioned release archive and checks its
SHA-256 checksum. It does not check the release signature: see
[Verifying a release](#verifying-a-release).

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

#### Installing a previous version

The same script, fetched straight from this repository, installs any published
release. List them, then pass the one you want:

```bash
curl -fsSL https://raw.githubusercontent.com/dias-andre/shield/main/install.sh \
  | sh -s -- --list-versions

curl -fsSL https://raw.githubusercontent.com/dias-andre/shield/main/install.sh \
  | sh -s -- --version 0.1.0
```

Releases from before the daemon existed (such as `0.1.0`) contain only the
`shield` binary, so they are installed without the systemd unit. Older releases
cannot open a vault that a newer release has saved (see the vault format
versions in the changelog), so keep a backup before going back.

### Pre-built binaries

Download the latest release from the [Releases](https://github.com/dias-andre/shield/releases) page:

| Platform | Architecture | File |
|----------|--------------|------|
| Linux    | x86_64       | `shield_0.2.0_linux_amd64.tar.gz` |
| Linux    | ARM64        | `shield_0.2.0_linux_arm64.tar.gz` |

Extract and install the CLI and the daemon:

```bash
tar -xzf shield_0.2.0_linux_*.tar.gz
install -m 0755 shield shieldd ~/.local/bin/
```

The archive does not include the systemd unit. Use the install script above if
you want it, or start the daemon by hand with `shieldd`.

Verify the download first: see [Verifying a release](#verifying-a-release).

### Build from source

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

## Verifying a release

This section is for installs that **did not come from an Arch Linux package
manager** (`pacman`, `paru`, `yay` and the like): the install script and
pre-built binaries. Packages built from the `PKGBUILD` are covered by its
checksum and do not need these steps.

Every release is signed. The maintainer signs `sha256sums.txt` with an SSH key
(namespace `shield-release`), which produces `sha256sums.txt.sig`. Because that
file lists the SHA-256 of every archive, one signature covers all of them. The
install script only checks the archive against `sha256sums.txt`, so verify the
signature yourself when you want to be sure the release is the maintainer's.

### 1. Get the files

Download these assets from the [Releases](https://github.com/dias-andre/shield/releases)
page into one empty folder:

* the archive for your architecture (`shield_<version>_linux_<arch>.tar.gz`)
* `sha256sums.txt`
* `sha256sums.txt.sig`

Then get the verification script and the list of trusted keys from a checkout
of the same release tag (this needs only `git` and `ssh-keygen`):

```bash
git clone --branch v0.2.0 https://github.com/dias-andre/shield.git
```

### 2. Verify

```bash
shield/scripts/verify-release.sh ./downloaded-release
```

This checks that the signature comes from a key listed in
`signing/allowed_signers`, and that the archives match the signed checksums.
Any mismatch stops with an error: do not use those files.

### 3. Confirm the key is the maintainer's

`signing/allowed_signers` lives in the repository, so on its own it only proves
that the release matches what the repository says. To prove whose key it is,
use one of these:

```bash
# Look the signing key up on the maintainer's GitHub account
shield/scripts/verify-release.sh --github dias-andre ./downloaded-release

# Or compare with a fingerprint you got from a place the repository cannot change
shield/scripts/verify-release.sh --fingerprint SHA256:... ./downloaded-release
```

Without one of them the script ends with a note saying the key itself was not
proven.

Maintainers: `scripts/release.sh --help` explains how to register a signing key
and build a signed release. It never uploads anything.

## Quick Start

Initialize your vault with a PIN (in the default mode, Shield also creates a key in your system keyring)

```bash
shield setup     # asks for the unlock method and a PIN
shield unlock    # confirm the PIN: setup leaves the vault locked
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
shield ssh aws-prod
```

The daemon serves the key to `ssh` through a temporary agent of its own, which
holds only that key and is closed when the session ends or the vault is locked.
Only that `shield` command and the processes it starts can use it.
Your own `ssh-agent` is not needed and is left untouched.

`shield connect` is the former name of this command. It still works, but is
deprecated.

### Copying files

`shield scp` takes the same arguments as `scp`. Write a saved server as
`name:path`; it is replaced by `user@host:path` and the port is passed along:

```bash
shield scp ./app.tar.gz aws-prod:/tmp/
shield scp aws-prod:/var/log/app.log .
shield scp -r ./site aws-prod:~/
```

For any other tool that runs ssh (`rsync`, `git`, `sftp`), `shield exec` runs a
command with the same temporary agent, with `SSH_AUTH_SOCK` pointing at it:

```bash
shield exec aws-prod rsync -av ./site/ ubuntu@10.0.0.5:/srv/site/
```

The key never reaches these commands, only the agent. It accepts just the
command and the processes it starts, and is closed when the command ends.
Copies between two saved servers are not supported.

## Unlocking the vault

| Mode | Needed to open the vault | Notes |
|------|--------------------------|-------|
| `keyring` (default) | PIN and a key in the Secret Service | Losing the keyring means losing the vault. |
| `pin` | PIN only | Works without a keyring and the file can be moved to another machine. Use a long passphrase: it is the only protection of the file. |

`shield setup` asks which one to use. Setting `SHIELD_UNLOCK_MODE` answers in
advance, and changes the mode of an existing vault on unlock:

```bash
SHIELD_UNLOCK_MODE=pin shield setup     # create a PIN-only vault
SHIELD_UNLOCK_MODE=keyring shield unlock  # unlock and switch an existing vault
shield unlock                            # keeps the vault's mode
```

Without the variable, `setup` preselects the mode in
`~/.config/shield/config.toml` and existing vaults keep theirs. Switching mode re-encrypts the vault and keeps
the previous file next to it. That backup is still protected the old way, so
delete it once you no longer need it.

```toml
[unlock]
mode = "keyring"             # or "pin"
keyring_collection = "login"

[crypto]
suite = "mlkem1024-aes256gcm"  # or "aes256gcm"
```

Restart the daemon after editing the file.

### PIN length

New PINs need at least 8 characters in `keyring` mode and 15 in `pin` mode. Any
characters are accepted. Vaults that already have a shorter PIN still open.

## Vault location

The daemon decides which vault it serves: its `SHIELD_VAULT_PATH`, then
`vault.storage_dir` in `config.toml`, then `$XDG_DATA_HOME/shield/keys.vault`.
The CLI cannot select another one and is never told where it is; setting the
variable for a `shield` command has no effect.

To change it for the installed service, add the variable to the unit with
`systemctl --user edit shield.service`:

```ini
[Service]
Environment=SHIELD_VAULT_PATH=%h/vaults/work.vault
```

Then run `systemctl --user restart shield.service`.

## Backups and migrations

Backups are copies of the encrypted file. Shield makes one before every change to
the entries, keeping the last `backup.max_keep` (10), and one before a migration,
mode change, reset or restore, which are never deleted automatically.

```bash
shield backup create
shield backup list
shield backup restore <name>   # asks for the backup's PIN, then run `shield unlock`
```

They are kept in `backup.dir`, or in `.snapshots/` next to the vault. A backup in `keyring` mode needs its key in your keyring:
copying the files alone to another machine is not enough. Removed entries remain
in older backups until those are deleted.

Vaults written by earlier releases are migrated by `shield unlock`, which keeps
their protection (PIN only, or PIN and keyring) and a copy of the old file.

## Exporting entries

`shield export entries` writes the servers in the vault to stdout without any
secret (name, user, host and port):

```bash
shield export entries > servers.json                  # JSON, format "shield-entries" v1
shield export entries --format ssh-config >> ~/.ssh/config   # Host blocks
```

Entries whose name, user or host contain characters that ssh would interpret
(spaces, `*`, `?`, quotes, newlines) are left out of the ssh config, with a
warning, so an entry can never change what the generated config means.

To leave Shield with your keys, `--include-keys` writes the private keys as
**plaintext files** into a new directory, together with the document:

```bash
shield export entries --include-keys --dir ~/shield-export --format ssh-config
```

The directory must not exist yet (it is created with mode 0700, files with 0600),
shield asks for confirmation unless you pass `--yes`, and the ssh config
references the key files with `IdentityFile`. This undoes the point of keeping
keys in the vault: delete the directory as soon as you have imported the keys
elsewhere.

## Exporting the vault

`shield export vault FILE` writes a copy of the vault that opens on another
machine. The copy is re-encrypted to `pin` mode, so it needs only its own PIN
(at least 15 characters) and no keyring key. You are asked for the PIN of the
current vault, then for the new PIN twice. The vault itself is not changed and
`FILE` must not exist yet. Copy it to the vault path of the other machine's daemon
and run `shield unlock`.

`--raw` copies the encrypted file as it is, without asking for a PIN. A vault in
keyring mode will not open from that copy without this machine's keyring key.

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

Contributions must be made in the developer's own name, not in the name of a
coding agent. You are welcome to use one, but you are the author of what you
submit: commit as yourself, without `Co-Authored-By` trailers or other
attribution to the agent.
