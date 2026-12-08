// Copyright (C) 2026 André de Oliveira Dias (diaso.andre@outlook.com)

// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.

// Package cli implements the shield CLI commands and flags.
package cli

import (
	"context"
	"fmt"
	"os"

	"github.com/dias-andre/shield/internal/core"
	shieldv1 "github.com/dias-andre/shield/internal/gen/shield/v1"
	"github.com/dias-andre/shield/internal/utils"
	"github.com/spf13/cobra"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

var globalClient *daemonClient

// daemonClient groups the stubs sharing one connection to the daemon.
type daemonClient struct {
	conn        *grpc.ClientConn
	health      shieldv1.HealthServiceClient
	vault       shieldv1.VaultServiceClient
	entries     shieldv1.EntryServiceClient
	credentials shieldv1.CredentialServiceClient
	backups     shieldv1.BackupServiceClient
}

var rootCmd = &cobra.Command{
	Use:           "shield",
	SilenceErrors: true,
	SilenceUsage:  true,
	Version:       "0.2.0",
	Short:         "Tool for managing encrypted SSH keys",
}

// connectDaemon prepares the daemon client. The socket is only dialed on the
// first call.
func connectDaemon() error {
	if globalClient != nil {
		return nil
	}
	// The socket is reachable only by its owner and the daemon checks the peer
	// UID, so the transport needs no TLS.
	conn, err := grpc.NewClient("unix:"+utils.GetSocket(),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithChainUnaryInterceptor(readableErrors, selectVault),
	)
	if err != nil {
		return fmt.Errorf("failed to connect to shield daemon: %w", err)
	}
	globalClient = &daemonClient{
		conn:        conn,
		health:      shieldv1.NewHealthServiceClient(conn),
		vault:       shieldv1.NewVaultServiceClient(conn),
		entries:     shieldv1.NewEntryServiceClient(conn),
		credentials: shieldv1.NewCredentialServiceClient(conn),
		backups:     shieldv1.NewBackupServiceClient(conn),
	}
	return nil
}

// daemonError shows only the status message to the user while keeping the status
// code available to status.Code.
type daemonError struct{ status *status.Status }

func (e daemonError) Error() string {
	if e.status.Code() == codes.Unavailable {
		return fmt.Sprintf("failed to connect to shield daemon: %s (is shieldd running?)", e.status.Message())
	}
	return e.status.Message()
}

func (e daemonError) GRPCStatus() *status.Status { return e.status }

func readableErrors(ctx context.Context, method string, req, reply any, cc *grpc.ClientConn, invoker grpc.UnaryInvoker, opts ...grpc.CallOption) error {
	if err := invoker(ctx, method, req, reply, cc, opts...); err != nil {
		return daemonError{status.Convert(err)}
	}
	return nil
}

// selectVault tells the daemon which vault SHIELD_VAULT_PATH names.
func selectVault(ctx context.Context, method string, req, reply any, cc *grpc.ClientConn, invoker grpc.UnaryInvoker, opts ...grpc.CallOption) error {
	if configured := os.Getenv(core.EnvVaultPath); configured != "" {
		path, err := utils.ExpandPath(configured)
		if err != nil {
			return fmt.Errorf("%s: %w", core.EnvVaultPath, err)
		}
		ctx = metadata.AppendToOutgoingContext(ctx, core.VaultPathMetadata, path)
	}
	return invoker(ctx, method, req, reply, cc, opts...)
}

func closeDaemon() {
	if globalClient != nil {
		_ = globalClient.conn.Close()
		globalClient = nil
	}
}

func Execute() {
	err := rootCmd.Execute()
	closeDaemon()
	if err != nil {
		fmt.Printf("Error: %v\n", err)
		os.Exit(1)
	}
}
