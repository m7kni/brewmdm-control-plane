package main

import (
	"errors"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/lostmode"
)

// Lost Mode routes exist whenever MDM is configured. Every command and every
// location read re-proves fresh capability authority in its own transaction.
func newMDMLostModeRuntime(process config.Config, pool *pgxpool.Pool, sessions httpapi.OwnerEnrollmentSessions) (*httpapi.MDMLostModeRoutesConfig, error) {
	if process.MDM == nil {
		return nil, nil
	}
	if pool == nil || sessions == nil {
		return nil, errors.New("MDM Lost Mode storage unavailable")
	}
	return &httpapi.MDMLostModeRoutesConfig{Sessions: sessions, Service: lostmode.NewService(pool, audit.NewPostgresAppender()).WithLocationRetentionSource(locationRetentionTxSource(runtimeSettingsSource(pool))), ExpectedOrigin: process.PublicOrigin}, nil
}
