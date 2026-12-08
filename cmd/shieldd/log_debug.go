//go:build debug

package main

import "log/slog"

// Debug builds also log internal details, such as where the vault is.
const logLevel = slog.LevelDebug
