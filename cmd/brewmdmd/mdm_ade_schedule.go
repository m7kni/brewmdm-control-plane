package main

import (
	"context"
	"errors"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adesync"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/betaprogramme"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
)

type adeScheduledRuntime struct {
	source        adeOperatorSource
	store         *adesync.PostgresStore
	schedule      *adesync.ScheduleRunner
	origin        string
	settings      runtimesettings.Source
	betaCatalogue *betaprogramme.PostgresCatalogue
}

// expectedADESource retains the authenticated selection for this admission.
// A concurrent token import cannot silently move a claimed run to another
// credential generation or another configured server.
type expectedADESource struct {
	adeOperatorSource
	expected ade.CredentialCoordinates
}

func (s expectedADESource) Coordinates(ctx context.Context) (ade.CredentialCoordinates, error) {
	c, err := s.adeOperatorSource.Coordinates(ctx)
	if err != nil || c != s.expected {
		return ade.CredentialCoordinates{}, ade.ErrCustodyUnavailable
	}
	return c, nil
}

// Run is one ADE sync scheduler tick. A tick with no usable custody or no due
// run is idle; a claimed run or a failure before the claim is observed work.
func (r *adeScheduledRuntime) Run(ctx context.Context) error {
	tick := obs.StartWorkerTick(ctx, obs.WorkerADESyncScheduler)
	ran, err := r.run(ctx)
	switch {
	case err != nil:
		tick.Failed(obs.WorkerCauseUnavailable)
	case ran:
		tick.Completed()
	default:
		tick.Idle()
	}
	return err
}

func (r *adeScheduledRuntime) run(ctx context.Context) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	coordinates, err := r.source.Coordinates(ctx)
	if errors.Is(err, ade.ErrCustodyUnavailable) || errors.Is(err, ade.ErrConversionRequired) {
		return false, nil
	}
	if err != nil {
		return false, adesync.ErrUnavailable
	}
	account, _, err := r.source.AccountMetadata(ctx, coordinates)
	if err != nil {
		return false, adesync.ErrUnavailable
	}
	interval, err := runtimesettings.ADESyncIntervalSeconds.Get(ctx, r.settings)
	if err != nil {
		return false, adesync.ErrUnavailable
	}
	binding := adesync.Binding{ServerID: account.ServerUUID, CredentialVersion: coordinates.Version}
	source := expectedADESource{r.source, coordinates}
	clientConfig := ade.ClientConfig{UserAgent: "BrewMDM ADE maintenance/1", Timeout: 30 * time.Second}
	return r.schedule.RunDueAtCadence(ctx, binding, runtimesettings.Seconds(interval), func(ctx context.Context) (adesync.SyncSummary, error) {
		return syncThenRefreshBeta(ctx, func(ctx context.Context) (adesync.SyncSummary, error) {
			return r.syncDevices(ctx, source, clientConfig)
		}, func(ctx context.Context) { refreshBetaCatalogue(ctx, source, clientConfig, r.betaCatalogue) })
	})
}

// syncThenRefreshBeta gives the claimed device sync first use of the deadline
// and runs the beta programme lookup only after a sync that succeeded: a
// failed sync means the ADE connection is not usable now. A separate lookup
// outcome never changes Apple's device-sync result or requests a device update.
func syncThenRefreshBeta(ctx context.Context, sync func(context.Context) (adesync.SyncSummary, error), refresh func(context.Context)) (adesync.SyncSummary, error) {
	summary, err := sync(ctx)
	if err == nil {
		refresh(ctx)
	}
	return summary, err
}

func (r *adeScheduledRuntime) syncDevices(ctx context.Context, source expectedADESource, clientConfig ade.ClientConfig) (adesync.SyncSummary, error) {
	service, clearClient, err := newADELifecycleService(ctx, source, clientConfig, r.store, r.origin)
	if err != nil {
		if !ade.RecordFailure(ctx, err) {
			obs.RecordADEFailure(ctx, obs.StepADESync, obs.CauseADECredentialUnavailable, 0)
		}
		return adesync.SyncSummary{}, err
	}
	defer clearClient()
	days, err := runtimesettings.ADEFullSyncIntervalDays.Get(ctx, r.settings)
	if err != nil {
		return adesync.SyncSummary{}, adesync.ErrUnavailable
	}
	return service.PeriodicSyncWithSummary(ctx, time.Duration(days)*24*time.Hour)
}

func refreshBetaCatalogue(ctx context.Context, source expectedADESource, cfg ade.ClientConfig, catalogue *betaprogramme.PostgresCatalogue) {
	if catalogue != nil && ctx.Err() == nil {
		_, err := betaprogramme.RefreshCatalogue(ctx, source, cfg, catalogue)
		switch {
		case err == nil || ctx.Err() != nil:
		case errors.Is(err, betaprogramme.ErrReofferIncomplete):
			obs.Logger(ctx).WarnContext(ctx, "MDM ADE beta programme reoffer incomplete")
		default:
			obs.Logger(ctx).WarnContext(ctx, "MDM ADE beta programme catalogue refresh failed")
		}
	}
}

func (runner *periodicMDMMaintenanceRunner) sweepADEDeviceSync(ctx context.Context) {
	if runner.adeSync == nil {
		return
	}
	if err := runner.adeSync.Run(ctx); err != nil && ctx.Err() == nil {
		runner.logger.WarnContext(ctx, "MDM ADE device sync tick failed")
	}
}
