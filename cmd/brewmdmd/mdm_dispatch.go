package main

import (
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/onboarding"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/push"
)

func newMDMDispatchRuntime(process config.Config, pool *pgxpool.Pool, envelope *brewcrypto.InstanceDEKManager, appender audit.Appender) (serviceRunner, error) {
	if process.MDM == nil {
		return idleServiceRunner{}, nil
	}
	if envelope == nil {
		return nil, onboarding.ErrUnavailable
	}
	custody, err := onboarding.NewPostgresCustody(pool, envelope)
	if err != nil {
		return nil, err
	}
	recorder, err := push.NewPostgresOutcomeRecorder(pool, appender)
	if err != nil {
		return nil, err
	}
	return push.NewPostgresDispatcher(pool, recorder, custody)
}
