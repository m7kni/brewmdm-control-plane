package main

import (
	"github.com/jackc/pgx/v5/pgxpool"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrolmentlife"
	"math"
)

// newMDMInactiveRetirementRuntime composes reviewed retirement of inactive
// enrolments over the already-composed lifecycle service. It adds no
// background actor: every retirement is the existing Retire under the
// confirming Owner's fresh native session. Absent lifecycle means absent routes.
func newMDMInactiveRetirementRuntime(origin string, pool *pgxpool.Pool, sessions *auth.Store, lifecycle *httpapi.MDMEnrolmentLifecycleRoutesConfig, limits adminapi.Limits) (*httpapi.MDMInactiveRetirementRoutesConfig, error) {
	if lifecycle == nil {
		return nil, nil
	}
	retirer, ok := lifecycle.Service.(enrolmentlife.InactiveRetirer)
	if !ok {
		return nil, enrolmentlife.ErrUnavailable
	}
	pageItems, okPage := limitInt(limits.PageItems)
	minimumDays, okMin := limitInt(limits.InactiveEnrolmentRetirementMinimumDays)
	maximumDays, okMax := limitInt(limits.InactiveEnrolmentRetirementMaximumDays)
	if !okPage || !okMin || !okMax {
		return nil, enrolmentlife.ErrUnavailable
	}
	service, err := enrolmentlife.NewInactiveRetirement(enrolmentlife.InactiveConfig{
		Pool: pool, Retirer: retirer, PageItems: pageItems,
		Bounds: enrolmentlife.InactiveBounds{MinimumDays: minimumDays, MaximumDays: maximumDays},
	})
	if err != nil {
		return nil, err
	}
	return &httpapi.MDMInactiveRetirementRoutesConfig{Sessions: sessions, Service: service, ExpectedOrigin: origin, Limits: limits}, nil
}

// limitInt converts a limits-file bound to int, refusing values that do not fit.
func limitInt(value uint64) (int, bool) {
	if value > math.MaxInt32 {
		return 0, false
	}
	return int(value), true
}
