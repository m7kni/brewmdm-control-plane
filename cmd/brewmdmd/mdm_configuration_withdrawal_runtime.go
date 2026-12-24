package main

import (
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/cohort"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
)

// newMDMConfigurationWithdrawalRuntime mounts the withdraw-from-all-targets
// routes only where the cohort console is mounted: they reuse that service's
// preview, materializer and source fence, so they exist exactly when it does.
// The declaration operator service is built like the declaration console's, so
// a direct unassign writes the same receipt and audit entry.
func newMDMConfigurationWithdrawalRuntime(process config.Config, pool *pgxpool.Pool, cohorts *httpapi.MDMCohortRoutesConfig) (*httpapi.MDMConfigurationWithdrawalRoutesConfig, error) {
	if cohorts == nil || process.MDM == nil {
		return nil, nil
	}
	appender := audit.NewPostgresAppender()
	operator := declarative.NewOperatorService(pool, appender, true, process.MDM.AssetOrigin).WithStatusSubscriptionsEnabled(true)
	withdrawer, err := cohort.NewWithdrawer(cohorts.Service, appender, operator)
	if err != nil {
		return nil, err
	}
	return &httpapi.MDMConfigurationWithdrawalRoutesConfig{Sessions: cohorts.Sessions, Service: withdrawer, ExpectedOrigin: cohorts.ExpectedOrigin}, nil
}
