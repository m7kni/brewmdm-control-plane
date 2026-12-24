package main

import (
	"errors"

	"github.com/jackc/pgx/v5/pgxpool"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/softwareupdate"
)

// The owner enforce-latest routes exist whenever MDM is configured. They store
// an intent and its resolved target and add no background actor and no
// publication: a resolved target reaches a device only through the cohort
// publish routes and their deadline-continuity floor (a stored group is
// prepared into a cohort preview that the owner publishes). Each cohort is grouped by
// the hardware of the devices the cohort service reads.
func newMDMUpdateLatestRuntime(process config.Config, pool *pgxpool.Pool, sessions *auth.Store, cohorts *httpapi.MDMCohortRoutesConfig, limits adminapi.Limits) (*httpapi.MDMUpdateLatestRoutesConfig, error) {
	if process.MDM == nil || cohorts == nil {
		return nil, nil
	}
	if pool == nil || sessions == nil {
		return nil, errors.New("MDM enforce-latest storage unavailable")
	}
	service, err := softwareupdate.NewLatestOwner(pool, cohorts.Service)
	if err != nil {
		return nil, err
	}
	// The cohort service prepares a stored group for the cohort publish path.
	return &httpapi.MDMUpdateLatestRoutesConfig{Sessions: sessions, Service: service, Publications: cohorts.Service, ExpectedOrigin: process.PublicOrigin, Limits: limits}, nil
}
