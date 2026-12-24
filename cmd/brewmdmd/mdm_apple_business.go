package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"path/filepath"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/applebusiness"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/credentialalarm"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
)

// mdmAppleBusinessInterval paces the Apple Business key expiry observation
// and the organisation device sync. The alarm's narrowest window is seven
// days and Apple rate-limits the organisation API, so hourly is enough.
const mdmAppleBusinessInterval = time.Hour

// mdmAppleBusinessPassTimeout bounds one pass. A pass cut short keeps what it
// read: the sync records each pass and resumes capped walks on the next one.
const mdmAppleBusinessPassTimeout = 10 * time.Minute

// appleBusinessRuntime keeps one binding for the life of the process. A sync
// pass can never write linkage under a server different from the one it read.
// The private resolver reads the selected key file on each use.
type appleBusinessRuntime struct {
	binding     string
	server      applebusiness.MDMServerID
	client      *applebusiness.Client
	sync        *applebusiness.Sync
	activities  *applebusiness.ActivityService // set by wireActivities
	pool        *pgxpool.Pool
	publisher   credentialalarm.Publisher
	logger      *slog.Logger
	interval    time.Duration
	passTimeout time.Duration
	// pass is runPass; tests replace it.
	pass func(context.Context)
}

func newAppleBusinessRuntime(ctx context.Context, process config.Config, settings runtimesettings.Source, pool *pgxpool.Pool, publisher credentialalarm.Publisher, logger *slog.Logger, transport http.RoundTripper) (*appleBusinessRuntime, error) {
	if process.MDM == nil || process.AppleBusinessCustodyDir == "" {
		return nil, nil
	}
	if logger == nil {
		return nil, errors.New("MDM Apple Business integration requires a logger")
	}
	binding, err := runtimesettings.AppleBusinessBinding.Get(ctx, settings)
	if err != nil {
		// Keep the console available for recovery. Do not fall back to env or
		// a previously observed service when the saved setting cannot be read.
		logger.WarnContext(ctx, "Apple Business settings could not be loaded; restart after checking Settings")
		return nil, nil
	}
	if binding == "" {
		return nil, nil
	}
	if publisher == nil || process.PublicOrigin == "" {
		return nil, errors.New("MDM Apple Business integration requires a notification publisher and the public origin")
	}
	serverID, version, valid := runtimesettings.ParseAppleBusinessBinding(binding)
	if !valid {
		return nil, errors.New("MDM Apple Business binding is invalid")
	}
	instance := applebusiness.InstanceID(process.PublicOrigin)
	server := applebusiness.MDMServerID(serverID)
	path := applebusiness.CredentialPath(filepath.Join(process.AppleBusinessCustodyDir, version+".json"))
	resolver, err := applebusiness.NewFileResolver(instance, path, version)
	if err != nil {
		return nil, errors.New("MDM Apple Business credential reference is invalid")
	}
	client, err := applebusiness.NewClientWithTransport(instance, path, resolver, transport)
	if err != nil {
		return nil, errors.New("MDM Apple Business client is unavailable")
	}
	sync, err := applebusiness.NewSync(client, pool, server)
	if err != nil {
		return nil, errors.New("MDM Apple Business sync is unavailable")
	}
	runtime := &appleBusinessRuntime{binding: binding, server: server, client: client, sync: sync, pool: pool, publisher: publisher, logger: logger, interval: mdmAppleBusinessInterval, passTimeout: mdmAppleBusinessPassTimeout}
	runtime.pass = runtime.runPass
	return runtime, nil
}

func appleBusinessAuthorizer(pool *pgxpool.Pool) func(context.Context, auth.Session) error {
	return func(ctx context.Context, session auth.Session) error {
		return applebusiness.AuthorizeActivities(ctx, pool, session)
	}
}

func (business *appleBusinessRuntime) wireActivities(routes *httpapi.AppleBusinessActivityRoutesConfig, settings runtimesettings.Source, appender audit.Appender) error {
	activity, err := applebusiness.NewActivityService(business.client, business.pool, appender, business.server)
	if err != nil {
		return err
	}
	business.activities = activity
	current := func(ctx context.Context) bool {
		// Do not use the old connection after Settings changes.
		binding, err := runtimesettings.AppleBusinessBinding.Get(ctx, settings)
		return err == nil && binding == business.binding
	}
	routes.Connected = current
	routes.Lookup = func(ctx context.Context, session auth.Session, serial string) (applebusiness.OrgDeviceCandidate, error) {
		if !current(ctx) {
			return applebusiness.OrgDeviceCandidate{}, applebusiness.ErrActivityUnavailable
		}
		return activity.LookupDevice(ctx, session, serial)
	}
	routes.Submit = func(ctx context.Context, session auth.Session, input applebusiness.ActivityInput) (applebusiness.ActivityRecord, error) {
		if !current(ctx) {
			return applebusiness.ActivityRecord{}, applebusiness.ErrActivityUnavailable
		}
		return activity.Submit(ctx, session, input)
	}
	return nil
}

// run performs a pass at once and then every interval until ctx ends. Each
// pass has its own deadline.
func (business *appleBusinessRuntime) run(ctx context.Context) {
	ticker := time.NewTicker(business.interval)
	defer ticker.Stop()
	for {
		if ctx.Err() != nil {
			return
		}
		passCtx, cancel := context.WithTimeout(ctx, business.passTimeout)
		business.pass(passCtx)
		cancel()
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// runPass reports the key's custody expiry and then runs one read-only sync.
// It is never fatal and logs only fixed messages with a closed class:
// custody and upstream errors are dropped.
func (business *appleBusinessRuntime) runPass(ctx context.Context) {
	recorded, err := credentialalarm.ReportAppleBusinessCredentialExpiry(ctx, business.pool, business.client, business.publisher)
	if err != nil {
		message := "MDM Apple Business key expiry alarm tick skipped"
		if recorded {
			message = "MDM Apple Business key custody unreadable; alarm raised from the stored expiry"
		}
		business.logger.WarnContext(ctx, message, "error.type", string(credentialalarm.ClassifyAppleBusinessFailure(err)))
	}
	_, err = business.sync.Run(ctx)
	if err != nil {
		business.logger.WarnContext(ctx, "MDM Apple Business organisation sync incomplete", "error.type", applebusiness.FailureClass(err))
	}
	// A pass cancelled by shutdown or a lost lease says nothing about the
	// connection, so the previous outcome stands.
	if errors.Is(ctx.Err(), context.Canceled) {
		return
	}
	if recordErr := business.recordOutcome(ctx, err == nil); recordErr != nil {
		business.logger.WarnContext(ctx, "MDM Apple Business sync outcome could not be recorded")
	}
}

// recordOutcome stores the last pass's result for this binding, so that every
// node reports it and a restart keeps it. It outlives the pass's deadline: a
// timed-out pass is an outcome too.
func (business *appleBusinessRuntime) recordOutcome(ctx context.Context, succeeded bool) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	_, err := business.pool.Exec(ctx, `INSERT INTO apple_business_sync_state(singleton,pass_generation,last_sync_binding,last_sync_succeeded,last_sync_at)
VALUES(true,1,$1,$2,clock_timestamp())
ON CONFLICT (singleton) DO UPDATE SET last_sync_binding=EXCLUDED.last_sync_binding,last_sync_succeeded=EXCLUDED.last_sync_succeeded,last_sync_at=EXCLUDED.last_sync_at`, business.binding, succeeded)
	return err
}

// lastOutcome reads the stored result for this binding. known is false until a
// pass under it has finished.
func (business *appleBusinessRuntime) lastOutcome(ctx context.Context) (succeeded, known bool, err error) {
	err = business.pool.QueryRow(ctx, `SELECT last_sync_succeeded FROM apple_business_sync_state WHERE singleton AND last_sync_binding=$1`, business.binding).Scan(&succeeded)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, false, nil
	}
	return succeeded, err == nil, err
}

// Run keeps Apple latency off the other maintenance loops. The shutdown wait
// stays bounded, including if deployment custody became a blocking file.
func (business *appleBusinessRuntime) Run(ctx context.Context) error {
	if business == nil {
		return idleServiceRunner{}.Run(ctx)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		business.run(ctx)
	}()
	<-ctx.Done()
	select {
	case <-done:
	case <-time.After(30 * time.Second):
	}
	return nil
}
