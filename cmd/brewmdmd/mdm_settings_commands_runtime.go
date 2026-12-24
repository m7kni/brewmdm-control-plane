package main

import (
	"errors"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/settings"
)

func newMDMSettingsCommandsRuntime(process config.Config, pool *pgxpool.Pool, sessions httpapi.OwnerEnrollmentSessions) (*httpapi.MDMSettingsCommandsRoutesConfig, error) {
	if process.MDM == nil {
		return nil, nil
	}
	if pool == nil || sessions == nil {
		return nil, errors.New("MDM Settings commands storage unavailable")
	}
	return &httpapi.MDMSettingsCommandsRoutesConfig{Sessions: sessions, Service: settings.NewService(pool, audit.NewPostgresAppender()), ExpectedOrigin: process.PublicOrigin}, nil
}
