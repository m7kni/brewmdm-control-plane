package main

import (
	"errors"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/remoteops"
)

func newMDMRemoteOperationsRuntime(process config.Config, pool *pgxpool.Pool, sessions httpapi.OwnerEnrollmentSessions) (*httpapi.MDMRemoteOperationsRoutesConfig, error) {
	if process.MDM == nil {
		return nil, nil
	}
	if pool == nil || sessions == nil {
		return nil, errors.New("MDM remote operations storage unavailable")
	}
	return &httpapi.MDMRemoteOperationsRoutesConfig{Sessions: sessions, Service: remoteops.NewService(pool, audit.NewPostgresAppender()), ExpectedOrigin: process.PublicOrigin}, nil
}
