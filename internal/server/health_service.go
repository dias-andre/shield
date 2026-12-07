package server

import (
	"context"
	"log/slog"

	shieldv1 "github.com/dias-andre/shield/internal/gen/shield/v1"
)

type healthService struct {
	shieldv1.UnimplementedHealthServiceServer
}

func (h *healthService) Ping(_ context.Context, req *shieldv1.PingRequest) (*shieldv1.PingResponse, error) {
	slog.Debug("ping received", "number", req.GetNumber())
	return &shieldv1.PingResponse{Number: req.GetNumber() * 2}, nil
}
