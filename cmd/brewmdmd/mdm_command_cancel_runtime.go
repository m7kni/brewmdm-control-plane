package main

import (
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
)

func newMDMCommandCancelRuntime(process config.Config, pool *pgxpool.Pool, sessions httpapi.OwnerEnrollmentSessions) *httpapi.MDMCommandCancelRoutesConfig {
	if process.MDM == nil {
		return nil
	}
	return &httpapi.MDMCommandCancelRoutesConfig{Sessions: sessions, Service: command.NewCancellation(pool, audit.NewPostgresAppender()), ExpectedOrigin: process.PublicOrigin}
}
