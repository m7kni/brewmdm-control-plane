package main

import (
	"context"
	"crypto/x509"
	"errors"
	"log/slog"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/accountdriven"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/activationlock"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adesync"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appinstall"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/betaprogramme"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/checkin"
	mdmcommand "github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/credentialalarm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrol"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/filevault"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/filevault/rotation"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/localadmin"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/lostmode"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/push"
	"github.com/m7kni/brewmdm-control-plane/internal/nodes"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
)

type periodicMDMMaintenanceRunner struct {
	inactiveAlarms         mdm.EnrolmentRetries
	subscriptions          declarative.StatusSubscriptionSweep
	appConfigurations      mdm.EnrolmentRetries
	verifications          mdm.EnrolmentRetries
	queue                  *mdmcommand.PostgresQueue
	appConfigurationCursor uuid.UUID
	recorder               *push.PostgresOutcomeRecorder
	rewakes                push.RewakeSweeper
	cadence                time.Duration
	fileVaultEscrowEnabled bool
	// activationLockDisabled is a test seam only: Activation Lock escrow ships
	// on with MDM (#1566) and composition never sets it.
	activationLockDisabled bool
	// locationRetention reads the Lost Mode retention runtime setting at each
	// sweep; nil (tests) is the seven-day default.
	locationRetention func(context.Context) time.Duration
	// certificateCadence reads the CertificateList interval runtime setting at
	// each sweep; nil (tests) is the shipped default.
	certificateCadence func(context.Context) time.Duration
	// installedApplicationsCadence and securityInfoCadence read the iPhone and
	// iPad inventory interval runtime settings at each sweep; nil means the
	// shipped interval.
	installedApplicationsCadence func(context.Context) time.Duration
	securityInfoCadence          func(context.Context) time.Duration
	// inventorySettings provides the DeviceInformation and ProfileList
	// intervals at each sweep. An absent value uses the shipped interval.
	inventorySettings runtimesettings.Source
	// ADE token expiry alarm: the custody projection and the notification
	// publisher. Both are nil only where no ADE custody is composed.
	adeSync      *adeScheduledRuntime
	adeExpiry    credentialalarm.ADEExpirySource
	adePublisher credentialalarm.Publisher
	// TLS chain expiry alarm: the handshake observation of the public origins
	// and the notification publisher, nil where either is not composed. The
	// observation runs at most once per tlsProbeInterval.
	tlsExpiry        credentialalarm.TLSChainSource
	tlsPublisher     credentialalarm.Publisher
	tlsProbeInterval time.Duration
	lastTLSProbe     time.Time
	localHealth      *nodes.LocalHealth
	// appsBooksPublisher carries the Apps and Books token expiry alarm, nil
	// where no notification publisher is composed. Its custody is the database.
	appsBooksPublisher     credentialalarm.Publisher
	fleetCertificateExpiry func(context.Context) error
	// enrolmentChain is the built-in CA's public hierarchy, root included,
	// empty where this server loaded no built-in CA.
	enrolmentChain       []*x509.Certificate
	identityRenewal      func(context.Context) error
	migrationWaveNotices func(context.Context) error
	// agentRollout settles and starts automatic agent enrolments (#4139), nil
	// where no MDM device handler is composed.
	agentRollout     func(context.Context) error
	localAdmin       *localadmin.Service
	optionalPackages declarative.OptionalPackageMaterialiser
	// heldAgentPackages starts the automatic fresh-Mac sequence for eligible
	// new enrolments and releases held steps (#3418) once the step before them
	// is reported installed; nil where no device origin is composed.
	heldAgentPackages interface {
		StartFreshMacSequences(context.Context) (int, error)
		ReleaseHeldAgentPackages(context.Context) (int, error)
	}
	logger *slog.Logger
}

// mdmTLSProbeInterval paces the TLS chain observation: the schedule's
// narrowest window is seven days, and a handshake every maintenance minute
// would only add load on the front end.
const mdmTLSProbeInterval = time.Hour

const mdmMaintenanceCadence = time.Minute

// Scan one page per tick. Continue from the last completed enrolment so the
// same low UUIDs cannot keep later targets from being reconciled.
const mdmAppConfigurationSweepBatch = 256

// mdmMaintenanceMaxBackoffTicks bounds the wait after repeated failed sweeps
// to five minutes, so expiry parking and retention stay close to schedule.
const mdmMaintenanceMaxBackoffTicks = 5

func newMDMMaintenanceRuntime(process config.Config, pool *pgxpool.Pool, appender audit.Appender, adeCredentials *ade.CredentialPreparation, publisher credentialalarm.Publisher, logger *slog.Logger) (serviceRunner, error) {
	return newMDMMaintenanceRuntimeWithOptionalPackages(process, pool, appender, adeCredentials, publisher, logger, nil, nil, nil)
}

func newMDMMaintenanceRuntimeWithOptionalPackages(process config.Config, pool *pgxpool.Pool, appender audit.Appender, adeCredentials *ade.CredentialPreparation, publisher credentialalarm.Publisher, logger *slog.Logger, optionalPackages *pkgcatalogue.Service, localAdmin *localadmin.Service, envelope *brewcrypto.InstanceDEKManager) (serviceRunner, error) {
	if process.MDM == nil {
		return idleServiceRunner{}, nil
	}
	recorder, err := push.NewPostgresOutcomeRecorder(pool, appender)
	if err != nil {
		return nil, err
	}
	if logger == nil {
		logger = obs.Logger(context.Background())
	}
	settings := runtimeSettingsSource(pool)
	runner := &periodicMDMMaintenanceRunner{
		queue: mdmcommand.NewPostgresQueue(pool), recorder: recorder, cadence: mdmMaintenanceCadence,
		fileVaultEscrowEnabled: process.MDM.FileVaultEscrowEnabled, logger: logger,
		locationRetention: locationRetentionSource(settings), certificateCadence: certificateListCadenceSource(settings),
		installedApplicationsCadence: installedApplicationsCadenceSource(settings), securityInfoCadence: securityInfoCadenceSource(settings),
		inventorySettings: settings, localAdmin: localAdmin,
	}
	runner.queue.WithMaintenanceRetries(&runner.appConfigurations, &runner.verifications)
	if optionalPackages != nil {
		runner.optionalPackages = optionalPackages
	}
	appSessions, err := newAppSessions(pool, envelope, settings)
	if err != nil {
		return nil, err
	}
	runner.queue.WithServerAppConfiguration(managementAppConfigurationSource(settings, process.MDMDeviceOrigin(), appSessions))
	if process.MDM != nil && process.MDMDeviceOrigin() != "" {
		applications, err := newMDMApplicationService(process, pool)
		if err != nil {
			return nil, err
		}
		runner.heldAgentPackages = applications
	}
	if adeCredentials != nil {
		if publisher == nil {
			return nil, errors.New("MDM maintenance ADE expiry alarm requires a notification publisher")
		}
		custody, err := ade.NewPreparedTokenCustody(pool, adeCredentials)
		if err != nil {
			return nil, err
		}
		runner.adeExpiry, runner.adePublisher = custody, publisher
		// The scheduled ADE sync ships on with MDM (#1566); it does nothing
		// until an ADE token is stored.
		{
			store, err := adesync.NewPostgresStore(pool)
			if err != nil {
				return nil, err
			}
			schedule, err := adesync.NewScheduleRunner(pool, publisher)
			if err != nil {
				return nil, err
			}
			runner.adeSync = &adeScheduledRuntime{source: custody, store: store, schedule: schedule, origin: process.MDMDeviceOrigin(), settings: settings}
			if envelope != nil {
				catalogue, err := betaprogramme.NewPostgresCatalogue(pool, envelope)
				if err != nil {
					return nil, err
				}
				runner.adeSync.betaCatalogue = catalogue
			}
		}
	}
	if publisher != nil {
		runner.appsBooksPublisher = publisher
		settings := runtimeSettingsSource(pool)
		runner.fleetCertificateExpiry = func(ctx context.Context) error {
			_, deviceErr := credentialalarm.ReportDeviceCertificateExpiry(ctx, pool, settings, runtimesettings.CertificateExpiryThreshold, publisher)
			_, chainErr := credentialalarm.ReportEnrolmentChainExpiry(ctx, pool, settings, runtimesettings.CertificateExpiryThreshold, runner.enrolmentChain, publisher)
			return errors.Join(deviceErr, chainErr)
		}
	}
	if publisher != nil && process.PublicOrigin != "" {
		// Check the device, enrolment and ACME endpoint first. The probe
		// deduplicates it when the console or asset host also serves it.
		origins := []string{process.MDMDeviceOrigin(), process.PublicOrigin}
		if process.MDM.AssetOrigin != "" {
			origins = append(origins, process.MDM.AssetOrigin)
		}
		probe, err := credentialalarm.NewOriginProbe(origins...)
		if err != nil {
			return nil, errors.New("MDM maintenance TLS chain alarm requires canonical HTTPS origins")
		}
		runner.tlsExpiry, runner.tlsPublisher, runner.tlsProbeInterval = probe, publisher, mdmTLSProbeInterval
	}
	return runner, nil
}

// pendingRetries supplies only this server's scheduled work for the channel
// the caller may read. A rollback can leave no stored manifest diagnostic.
func (runner *periodicMDMMaintenanceRunner) pendingRetries(enrolmentID string) []string {
	id, err := canonicalid.Read(enrolmentID)
	if err != nil {
		return nil
	}
	var pending []string
	if runner.subscriptions.Pending(id) {
		pending = append(pending, "status-subscriptions")
	}
	if runner.appConfigurations.Pending(id) {
		pending = append(pending, "app-configuration")
	}
	if runner.verifications.Pending(id) {
		pending = append(pending, "enterprise-verification")
	}
	if runner.rewakes.Retries.Pending(id) {
		pending = append(pending, "push-rewake")
	}
	return pending
}

func (runner *periodicMDMMaintenanceRunner) Run(ctx context.Context) error {
	if ctx == nil || runner == nil || runner.queue == nil || runner.recorder == nil || runner.cadence <= 0 || runner.logger == nil {
		return errors.New("MDM maintenance dependencies are unavailable")
	}
	defer runner.inactiveAlarms.Clear()
	defer runner.subscriptions.Clear()
	defer runner.appConfigurations.Clear()
	defer runner.verifications.Clear()
	defer runner.rewakes.Retries.Clear()
	if runner.localHealth != nil {
		// This node stops observing TLS when the singleton lease moves.
		defer runner.localHealth.TLSUnobserved.Store(false)
	}
	ticker := time.NewTicker(runner.cadence)
	defer ticker.Stop()
	backoff := obs.NewWorkerBackoff(mdmMaintenanceMaxBackoffTicks)
	for {
		if ctx.Err() != nil {
			return nil
		}
		tick := obs.StartWorkerTick(ctx, obs.WorkerMDMMaintenance)
		err := runner.sweep(ctx)
		if ctx.Err() != nil {
			return nil
		}
		switch {
		case err == nil:
			backoff.Succeeded()
		case mdm.IsTargetDeferred(err):
			tick.Failed(obs.WorkerCauseTaskFailed)
			runner.logger.WarnContext(ctx, "MDM maintenance deferred work for an enrolment")
			backoff.Succeeded()
		default:
			// A fixed message: driver errors can carry row values.
			tick.Failed(obs.WorkerCauseUnavailable)
			runner.logger.WarnContext(ctx, "MDM maintenance sweep failed; retrying next tick")
			backoff.Failed()
		}
		if !backoff.Wait(ctx, ticker.C) {
			return nil
		}
	}
}

func (runner *periodicMDMMaintenanceRunner) sweep(ctx context.Context) error {
	// Any node may run this pass, so one read of the database clock serves
	// every step that compares or stamps a time: a node whose own clock is
	// wrong cannot shred, rotate or re-ask early. A late step sees a read as
	// old as the pass has run, which only moves its deadline later.
	now, err := databaseTime(ctx, runner.queue.Pool())
	if err != nil {
		return err
	}
	// Early, so that a later step's fault cannot leave an anonymous client's
	// rows to grow.
	acmeErr := enrol.SweepACMEResidue(ctx, runner.queue.Pool(), now)
	accountDrivenErr := accountdriven.SweepUnfinished(ctx, runner.queue.Pool(), now)
	// Keep expiry parking and its durable alarm in the existing atomic query.
	_, parkErr := runner.queue.ParkExpired(ctx)
	if err := ctx.Err(); err != nil {
		return err
	}
	_, inactiveErr := runner.recorder.ReportInactiveWithRetries(ctx, checkin.InactivityThreshold, &runner.inactiveAlarms)
	_, bootstrapErr := checkin.SweepBootstrapTokenAlarms(ctx, runner.queue.Pool(), checkin.BootstrapTokenGrace)
	if err := ctx.Err(); err != nil {
		return err
	}
	_, verificationDeadlineErr := appinstall.SweepVerificationDeadlines(ctx, runner.queue.Pool())
	if err := ctx.Err(); err != nil {
		return err
	}
	verificationErr := runner.queue.RetryEnterpriseVerification(ctx)
	// Publish queued Settings intents even when a device has not polled on its
	// own. Keep the cursor across ticks, including partial pages that failed.
	nextAppConfiguration, appConfigurationErr := runner.queue.SweepAppConfigurationPage(ctx, runner.appConfigurationCursor, mdmAppConfigurationSweepBatch)
	runner.appConfigurationCursor = nextAppConfiguration
	// Observe terminal self-service failures after delivery verification has
	// settled. A failure here must not suppress the other maintenance work.
	_, selfServiceErr := pkgcatalogue.SweepSelfServiceFailures(ctx, runner.queue.Pool())
	// Lost Mode location retention: delete every fix past its expiry.
	retention := config.DefaultMDMLocationRetention
	if runner.locationRetention != nil {
		retention = runner.locationRetention(ctx)
	}
	_, locationErr := lostmode.SweepExpiredLocations(ctx, runner.queue.Pool(), now, retention)
	if err := ctx.Err(); err != nil {
		return err
	}
	subscriptionErr := runner.recomputeStatusSubscriptions(ctx)
	if err := ctx.Err(); err != nil {
		return err
	}
	runner.reconcileAgentPackageInstall(ctx)
	if runner.agentRollout != nil && ctx.Err() == nil {
		if err := runner.agentRollout(ctx); err != nil && ctx.Err() == nil {
			runner.logger.WarnContext(ctx, "automatic agent enrolment sweep incomplete")
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	// Q4 retention is independent of escrow enablement and of anomaly holds.
	// A scheduler fault cannot suppress the destructive retention sweep or
	// the push-certificate warning in this maintenance cycle.
	_, retentionErr := filevault.SweepRetiredPRKs(ctx, runner.queue.Pool(), now, 256)
	_, approvalExpiryErr := filevault.SweepExpiredAgentRevealApprovals(ctx, runner.queue.Pool(), 256)
	// A rotation whose command was parked, expired or cleared by re-enrolment
	// is settled whatever the switch says; this opens no key. It runs before
	// the SecurityInfo sweep so an unknown outcome is probed in the same tick.
	_, rotationErr := rotation.Sweep(ctx, runner.queue.Pool(), 256)
	var localAdminErr error
	if runner.localAdmin != nil {
		_, localAdminErr = runner.localAdmin.SweepRotations(ctx, now)
	}
	rewakeErr := runner.rewakes.Sweep(ctx, runner.queue.Pool())
	runner.sweepFileVaultRotationSchedule(ctx)
	var scheduleErr error
	if runner.fileVaultEscrowEnabled {
		_, scheduleErr = filevault.SweepSecurityInfo(ctx, runner.queue.Pool(), now, 256)
	}
	// Alert at 60/30/14/7 days before the annual push certificate expires and
	// once expired, through the existing audit-to-notification bridge, once
	// per (certificate expiry, window).
	recorded, certificateErr := runner.recorder.ReportCertificateExpiring(ctx)
	if certificateErr == nil && recorded {
		runner.logger.WarnContext(ctx, "MDM push certificate renewal due. Check the expiry in Settings > Setup and renew the existing certificate with the same Apple Account.")
	}
	var identityRenewalErr error
	if runner.identityRenewal != nil {
		identityRenewalErr = runner.identityRenewal(ctx)
	}
	runner.reportADETokenExpiry(ctx)
	runner.reportTLSChainExpiry(ctx)
	runner.reportAppsBooksTokenExpiry(ctx)
	runner.sweepActivationLockCustody(ctx, now)
	runner.sweepInstalledApplications(ctx, now)
	runner.sweepDeviceAndProfileInventory(ctx, now)
	runner.sweepCertificateInventory(ctx, now)
	if _, err := inventory.SweepIOSSecurityInfoEvery(ctx, runner.queue.Pool(), now, runner.cadenceOf(ctx, runner.securityInfoCadence)); err != nil && ctx.Err() == nil {
		runner.logger.WarnContext(ctx, "MDM iOS SecurityInfo sweep skipped")
	}
	runner.sweepADEDeviceSync(ctx)
	var fleetCertificateErr error
	if runner.fleetCertificateExpiry != nil {
		fleetCertificateErr = runner.fleetCertificateExpiry(ctx)
	}
	var migrationWaveErr error
	if runner.migrationWaveNotices != nil {
		migrationWaveErr = runner.migrationWaveNotices(ctx)
	}
	// Only a bare deferral can keep the normal cadence. A shared error in
	// the same pass must still slow the worker down.
	var deferred error
	if errors.Is(subscriptionErr, declarative.ErrSubscriptionSweepIncomplete) {
		deferred = mdm.ErrTargetDeferred
		subscriptionErr = nil
	}
	shared := errors.Join(subscriptionErr, acmeErr, accountDrivenErr, parkErr, bootstrapErr, verificationDeadlineErr, locationErr,
		approvalExpiryErr, certificateErr, fleetCertificateErr, migrationWaveErr)
	for _, err := range []error{inactiveErr, verificationErr, appConfigurationErr, rewakeErr, retentionErr, rotationErr, scheduleErr, identityRenewalErr, selfServiceErr, localAdminErr} {
		if mdm.IsTargetDeferred(err) {
			deferred = mdm.ErrTargetDeferred
		} else if err != nil {
			shared = errors.Join(shared, err)
		}
	}
	if shared != nil {
		return shared
	}
	return deferred
}

// Reserve half the minute for other maintenance even if a lock stalls the
// subscription page. Later jobs use the original context.
func (runner *periodicMDMMaintenanceRunner) recomputeStatusSubscriptions(ctx context.Context) error {
	engine := declarative.NewPostgresEngine(runner.queue.Pool(), false).WithStatusSubscriptionsEnabled(true)
	engine.WithOptionalPackageMaterialiser(runner.optionalPackages)
	return observeStatusSubscriptionTick(ctx, func(ctx context.Context) (int, error) {
		page, cancel := context.WithTimeout(ctx, mdmMaintenanceCadence/2)
		defer cancel()
		return engine.SweepStatusSubscriptions(page, &runner.subscriptions)
	})
}

// reconcileAgentPackageInstall revises agent-package declarations written
// before they requested an automatic install (#1719), starts the automatic
// fresh-Mac sequence for newly eligible supervised Macs, and publishes held
// steps whose prerequisite is now installed (#3418). It is idempotent, so a
// settled system finds nothing, and never fatal: a failure logs one fixed
// message and the next tick retries.
func (runner *periodicMDMMaintenanceRunner) reconcileAgentPackageInstall(ctx context.Context) {
	engine := declarative.NewPostgresEngine(runner.queue.Pool(), false).WithStatusSubscriptionsEnabled(true)
	if _, err := engine.ReconcileAgentPackageInstallBehavior(ctx); err != nil && ctx.Err() == nil {
		runner.logger.WarnContext(ctx, "agent package install behaviour reconcile skipped")
	}
	if runner.heldAgentPackages == nil {
		return
	}
	if _, err := runner.heldAgentPackages.StartFreshMacSequences(ctx); err != nil && ctx.Err() == nil {
		runner.logger.WarnContext(ctx, "fresh-Mac sequence start skipped")
	}
	if _, err := runner.heldAgentPackages.ReleaseHeldAgentPackages(ctx); err != nil && ctx.Err() == nil {
		runner.logger.WarnContext(ctx, "held agent package release skipped")
	}
}

// observeStatusSubscriptionTick spans only a sweep that recomputed at least one
// enrolment; a sweep with none is idle (debug log and count, no span).
func observeStatusSubscriptionTick(ctx context.Context, reconcile func(context.Context) (int, error)) error {
	tick := obs.StartWorkerTick(ctx, obs.WorkerStatusSubscriptionRecompute)
	recomputed, err := reconcile(ctx)
	switch {
	case err != nil:
		tick.Failed(obs.WorkerCauseUnavailable)
		return err
	case recomputed > 0:
		tick.Completed()
	default:
		tick.Idle()
	}
	return nil
}

// sweepActivationLockCustody fetches device-generated Activation Lock bypass
// codes inside their retrieval window and raises the missed-window alarm. Like
// the ADE expiry alarm it is never fatal: a failed tick logs one fixed message
// with no error text (driver errors can carry row values) and the next minute
// retries, so a custody fault cannot stop the other maintenance sweeps.
func (runner *periodicMDMMaintenanceRunner) sweepActivationLockCustody(ctx context.Context, now time.Time) {
	if runner.activationLockDisabled {
		return
	}
	if _, err := activationlock.Sweep(ctx, runner.queue.Pool(), now); err != nil && ctx.Err() == nil {
		runner.logger.WarnContext(ctx, "MDM Activation Lock custody sweep skipped")
	}
}

// sweepFileVaultRotationSchedule queues the FileVault recovery key rotations
// an Owner-set schedule has made due and raises the missed and failed
// rotation alarms (BMC-0385), then queues the rotations the Owner's
// rotate-after-reveal setting has made due (#340). It does nothing while the
// escrow switch is off. Like the Activation Lock sweep it is never fatal: a
// failed tick logs one fixed message with no error text and the next minute
// retries.
func (runner *periodicMDMMaintenanceRunner) sweepFileVaultRotationSchedule(ctx context.Context) {
	if _, err := rotation.SweepSchedule(ctx, runner.queue.Pool(), runner.fileVaultEscrowEnabled); err != nil && ctx.Err() == nil {
		runner.logger.WarnContext(ctx, "MDM FileVault rotation schedule sweep skipped")
	}
	if _, err := rotation.SweepAfterReveal(ctx, runner.queue.Pool(), runner.fileVaultEscrowEnabled); err != nil && ctx.Err() == nil {
		runner.logger.WarnContext(ctx, "MDM FileVault rotation after reveal sweep skipped")
	}
}

// cadenceOf reads one inventory interval; zero means the shipped interval.
func (runner *periodicMDMMaintenanceRunner) cadenceOf(ctx context.Context, source func(context.Context) time.Duration) time.Duration {
	if source == nil {
		return 0
	}
	return source(ctx)
}

// sweepInstalledApplications queues the daily installed-app inventory of each
// due supervised or device-enrolled device, Macs included. Like the Activation Lock
// sweep it is never fatal: a failed tick logs one fixed message with no error
// text and the next minute retries.
func (runner *periodicMDMMaintenanceRunner) sweepInstalledApplications(ctx context.Context, now time.Time) {
	if _, err := inventory.SweepInstalledApplicationsEvery(ctx, runner.queue.Pool(), now, runner.cadenceOf(ctx, runner.installedApplicationsCadence)); err != nil && ctx.Err() == nil {
		runner.logger.WarnContext(ctx, "MDM installed-application inventory sweep skipped")
	}
}

// sweepDeviceAndProfileInventory reads both intervals independently. A fault
// in one sweep does not suppress the other or the rest of maintenance.
func (runner *periodicMDMMaintenanceRunner) sweepDeviceAndProfileInventory(ctx context.Context, now time.Time) {
	informationCadence := runtimesettings.Seconds(runtimesettings.DeviceInformationCadenceSeconds.GetOrDefault(ctx, runner.inventorySettings))
	if _, err := inventory.SweepDeviceInformation(ctx, runner.queue.Pool(), now, informationCadence); err != nil && ctx.Err() == nil {
		runner.logger.WarnContext(ctx, "MDM DeviceInformation sweep skipped")
	}
	profileCadence := runtimesettings.Seconds(runtimesettings.ProfileListCadenceSeconds.GetOrDefault(ctx, runner.inventorySettings))
	if _, err := inventory.SweepProfileList(ctx, runner.queue.Pool(), now, profileCadence); err != nil && ctx.Err() == nil {
		runner.logger.WarnContext(ctx, "MDM ProfileList sweep skipped")
	}
}

// sweepCertificateInventory queues CertificateList on each due Mac, iPhone and
// iPad with AllowInspection, at the console's cadence setting and at once after a
// certificate profile install. Like the installed-application sweep it is
// never fatal: a failed tick logs one fixed message and the next minute retries.
func (runner *periodicMDMMaintenanceRunner) sweepCertificateInventory(ctx context.Context, now time.Time) {
	cadence := time.Duration(0)
	if runner.certificateCadence != nil {
		cadence = runner.certificateCadence(ctx)
	}
	if _, err := inventory.SweepCertificateInventory(ctx, runner.queue.Pool(), now, cadence); err != nil && ctx.Err() == nil {
		runner.logger.WarnContext(ctx, "MDM certificate inventory sweep skipped")
	}
}

// reportADETokenExpiry alarms the ADE server token on the same schedule
// through the same notification catalogue entry, once per (token expiry,
// window). It is never fatal: a failed tick is logged with a fixed message and
// a closed cause class, never the error text, and the next minute tick
// retries. Ending the maintenance runner here would stop the server over a renewal reminder.
func (runner *periodicMDMMaintenanceRunner) reportADETokenExpiry(ctx context.Context) {
	if runner.adeExpiry == nil {
		return
	}
	if _, err := credentialalarm.ReportADETokenExpiry(ctx, runner.queue.Pool(), runner.adeExpiry, runner.adePublisher); err != nil && ctx.Err() == nil {
		runner.logADETokenExpiryFailure(ctx, err)
	}
}

// logADETokenExpiryFailure logs one fixed warning with the closed cause class.
// The error is classified and dropped: custody, driver and server text can
// carry SQL, row values, the account hint or token coordinates.
func (runner *periodicMDMMaintenanceRunner) logADETokenExpiryFailure(ctx context.Context, err error) {
	runner.logger.WarnContext(ctx, "MDM ADE token expiry alarm tick skipped", "error.type", string(credentialalarm.ClassifyADEFailure(err)))
}

// reportAppsBooksTokenExpiry alarms each Apps and Books location token on the
// same schedule, from its active custody record. Like the ADE alarm it is never
// fatal: a failed tick logs one fixed message with a closed cause class, never
// the error text, and the next minute tick retries.
func (runner *periodicMDMMaintenanceRunner) reportAppsBooksTokenExpiry(ctx context.Context) {
	if runner.appsBooksPublisher == nil {
		return
	}
	if _, err := credentialalarm.ReportAppsBooksTokenExpiry(ctx, runner.queue.Pool(), runner.appsBooksPublisher); err != nil && ctx.Err() == nil {
		runner.logger.WarnContext(ctx, "MDM Apps and Books token expiry alarm tick skipped", "error.type", string(credentialalarm.ClassifyADEFailure(err)))
	}
}

// reportTLSChainExpiry alarms the TLS chain the public origins present on the
// same schedule through the same notification catalogue entry, once per
// (chain expiry, window). Like the ADE alarm it is never fatal: a failed
// observation logs one fixed message with a closed cause class, never the
// error text (handshake errors carry host and certificate names), and the
// next observation retries.
func (runner *periodicMDMMaintenanceRunner) reportTLSChainExpiry(ctx context.Context) {
	if runner.tlsExpiry == nil {
		return
	}
	now := time.Now()
	if !runner.lastTLSProbe.IsZero() && now.Sub(runner.lastTLSProbe) < runner.tlsProbeInterval {
		return
	}
	runner.lastTLSProbe = now
	recorded, err := credentialalarm.ReportTLSChainExpiry(ctx, runner.queue.Pool(), runner.tlsExpiry, runner.tlsPublisher)
	if runner.localHealth != nil && ctx.Err() == nil {
		if err == nil {
			runner.localHealth.TLSUnobserved.Store(false)
		} else if errors.Is(err, credentialalarm.ErrTLSChainUnverified) {
			runner.localHealth.TLSUnobserved.Store(true)
		}
	}
	if err == nil || ctx.Err() != nil {
		return
	}
	// A failed observation can still raise an alarm on the stored expiry.
	message := "MDM TLS chain expiry alarm tick skipped"
	if recorded {
		message = "MDM TLS chain observation failed; alarm raised from the stored expiry"
	}
	runner.logger.WarnContext(ctx, message, "error.type", string(credentialalarm.ClassifyTLSFailure(err)))
}
