package core

const (
	// EnvVaultPath selects the vault file, both for the CLI and as the daemon's
	// default.
	EnvVaultPath = "SHIELD_VAULT_PATH"
	// VaultPathMetadata carries the CLI's selection to the daemon.
	VaultPathMetadata = "shield-vault-path-bin"
)
