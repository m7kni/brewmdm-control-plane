package main

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/auditstream"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	"github.com/m7kni/brewmdm-control-plane/internal/email/emailtmpl"
	"github.com/m7kni/brewmdm-control-plane/internal/maintenance"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adesync"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
)

// Runtime settings (#1566). Every finished feature ships on; the values an
// Owner may change live in the runtime_settings store, edited in Settings >
// Features, and each handler below reads its value when it applies, so a
// change needs no restart. Composition builds a store over the pool it is
// given; the store is stateless, so each runtime may build its own.

func runtimeSettingsSource(pool *pgxpool.Pool) *runtimesettings.Store {
	return runtimesettings.NewStore(pool, runtimesettings.Shipped)
}

// packageReleaseCheckInterval reads the Owner's interval between upstream
// version checks of the built-in catalogue titles each time a round begins.
func packageReleaseCheckInterval(settings runtimesettings.Source) pkgcatalogue.ReleaseCheckInterval {
	return func(ctx context.Context) (time.Duration, error) {
		seconds, err := runtimesettings.PackageReleaseCheckIntervalSeconds.Get(ctx, settings)
		return time.Duration(seconds) * time.Second, err
	}
}

// within reads through tx when the caller holds one, never taking a second
// pool connection under it, and through the pool otherwise.
func within(settings *runtimesettings.Store, tx pgx.Tx) runtimesettings.Source {
	if tx != nil {
		return settings.InTx(tx)
	}
	return settings
}

// A read that fails never loosens what an Owner stored (fail closed): the
// release holds, retention is the schema's shortest, and the ADE floor reports
// unavailable so enrolment refuses with 503 and the device retries.

// adeAutomaticReleaseSource holds the Mac at Setup Assistant when the setting
// cannot be read; a later TokenUpdate, poll or sweep releases it.
func adeAutomaticReleaseSource(settings runtimesettings.Source) func(context.Context) bool {
	return func(ctx context.Context) bool {
		release, err := runtimesettings.ADEAutomaticRelease.Get(ctx, settings)
		return err == nil && release
	}
}

func adeAutomaticReleaseTxSource(settings *runtimesettings.Store) func(context.Context, pgx.Tx) bool {
	return func(ctx context.Context, tx pgx.Tx) bool {
		release, err := runtimesettings.ADEAutomaticRelease.Get(ctx, within(settings, tx))
		return err == nil && release
	}
}

// adeMinimumSource answers the empty value, which the ADE check and its
// refusal read treat as unavailable, when the setting cannot be read: falling
// back to the product floor could admit a Mac below the Owner's stored floor.
func adeMinimumSource(settings runtimesettings.Source) func(context.Context) string {
	return func(ctx context.Context) string {
		minimum, err := runtimesettings.ADEMacOSMinimumVersion.Get(ctx, settings)
		if err != nil {
			return ""
		}
		return minimum
	}
}

// locationRetentionSource uses the shortest retention the schema allows when
// the setting cannot be read, so a fix is never kept longer than the Owner's
// stored value, whatever it was.
func locationRetentionSource(settings runtimesettings.Source) func(context.Context) time.Duration {
	return func(ctx context.Context) time.Duration {
		return failClosedRetention(runtimesettings.LostModeLocationRetentionSeconds.Get(ctx, settings))
	}
}

func locationRetentionTxSource(settings *runtimesettings.Store) func(context.Context, pgx.Tx) time.Duration {
	return func(ctx context.Context, tx pgx.Tx) time.Duration {
		return failClosedRetention(runtimesettings.LostModeLocationRetentionSeconds.Get(ctx, within(settings, tx)))
	}
}

func failClosedRetention(seconds int64, err error) time.Duration {
	if err != nil {
		return config.MinimumMDMLocationRetention
	}
	return runtimesettings.Seconds(seconds)
}

// certificateListCadenceSource reads the CertificateList interval at each
// sweep. A setting that cannot be read falls back to the shipped day: a late
// or early inventory query loosens nothing.
func certificateListCadenceSource(settings runtimesettings.Source) func(context.Context) time.Duration {
	return func(ctx context.Context) time.Duration {
		return runtimesettings.Seconds(runtimesettings.CertificateListCadenceSeconds.GetOrDefault(ctx, settings))
	}
}

// installedApplicationsCadenceSource and securityInfoCadenceSource read the
// iPhone and iPad inventory intervals at each sweep. A setting that cannot be
// read falls back to its shipped day, as the certificate interval does.
func installedApplicationsCadenceSource(settings runtimesettings.Source) func(context.Context) time.Duration {
	return func(ctx context.Context) time.Duration {
		return runtimesettings.Seconds(runtimesettings.InstalledApplicationsCadenceSeconds.GetOrDefault(ctx, settings))
	}
}

func securityInfoCadenceSource(settings runtimesettings.Source) func(context.Context) time.Duration {
	return func(ctx context.Context) time.Duration {
		return runtimesettings.Seconds(runtimesettings.SecurityInfoCadenceSeconds.GetOrDefault(ctx, settings))
	}
}

func endpointStoppedReportingSource(settings runtimesettings.Source) func(context.Context) time.Duration {
	return func(ctx context.Context) time.Duration {
		return runtimesettings.Seconds(runtimesettings.EndpointStoppedReportingSeconds.GetOrDefault(ctx, settings))
	}
}

// auditStreamPrivatePolicy is read by the audit stream sender on every delivery
// attempt. A delivery runs inside a transaction that holds a pool connection,
// so the read goes through that transaction when the context carries it and
// never takes a second connection under it. A setting that cannot be read
// refuses private destinations.
func auditStreamPrivatePolicy(settings *runtimesettings.Store) auditstream.PrivateDestinationPolicy {
	return func(ctx context.Context) (bool, error) {
		var source runtimesettings.Source = settings
		if tx, ok := auditstream.TxFromContext(ctx); ok {
			source = settings.InTx(tx)
		}
		return runtimesettings.AuditStreamAllowPrivateDestinations.Get(ctx, source)
	}
}

// newAuditStreamSender is the production audit stream sender: the shipped
// delivery settings, with private destinations decided by the Owner's runtime
// setting at each attempt.
func newAuditStreamSender(settings auditstream.Settings, source *runtimesettings.Store, options ...auditstream.SenderOption) *auditstream.NetSender {
	return auditstream.NewNetSender(settings, append([]auditstream.SenderOption{auditstream.WithPrivateDestinationPolicy(auditStreamPrivatePolicy(source))}, options...)...)
}

// employeeContactSource reads the organisation and support contact for a
// message. A read that fails shows none: the message still goes out.
func employeeContactSource(settings *runtimesettings.Store) func(context.Context) emailtmpl.Contact {
	return func(ctx context.Context) emailtmpl.Contact {
		organisation, err := settings.Organisation(ctx)
		if err != nil {
			return emailtmpl.Contact{}
		}
		return emailtmpl.Contact{
			OrganisationName: organisation.DisplayName,
			HelpDeskName:     organisation.HelpDeskName,
			SupportEmail:     organisation.SupportEmail,
			SupportPhone:     organisation.SupportPhone,
			SupportLink:      organisation.SupportLink,
		}
	}
}

// enrolmentOrganisationSource reads the organisation name a newly issued
// enrolment profile shows on the device, through the issuing transaction when
// there is one. A read that fails leaves it out: it never refuses an enrolment.
func enrolmentOrganisationSource(settings *runtimesettings.Store) func(context.Context, pgx.Tx) string {
	return func(ctx context.Context, tx pgx.Tx) string {
		return runtimesettings.OrganisationDisplayName.GetOrDefault(ctx, within(settings, tx))
	}
}

// adeContactDefaultsSource reads the support contact a new Automated Device
// Enrolment profile takes for a field the operator left out. A read that fails
// refuses the definition: a published profile cannot be given the contact
// later.
func adeContactDefaultsSource(settings *runtimesettings.Store) func(context.Context) (adesync.ContactDefaults, error) {
	return func(ctx context.Context) (adesync.ContactDefaults, error) {
		organisation, err := settings.Organisation(ctx)
		if err != nil {
			return adesync.ContactDefaults{}, err
		}
		return adesync.ContactDefaults{SupportEmailAddress: organisation.SupportEmail, SupportPhoneNumber: organisation.SupportPhone}, nil
	}
}

// advisoryProvidersSwitch contacts the public advisory services only on a
// definite "on": a setting that cannot be read sends nothing outside.
func advisoryProvidersSwitch(settings runtimesettings.Source) func(context.Context) bool {
	return func(ctx context.Context) bool {
		enabled, err := runtimesettings.AdvisoryProvidersEnabled.Get(ctx, settings)
		return err == nil && enabled
	}
}

// generalSessionLifetimesSource is read by the browser session gate and every
// other check auth.UseGeneralSessionLifetimes names, through the transaction
// that checks the session (#1567), so a change applies to sessions already
// signed in at their next request. A read that fails refuses that request. A
// stored value the registry no longer accepts reads as the shipped default, as
// every runtime setting does, and that default can be longer than the value
// that was stored.
func generalSessionLifetimesSource(settings *runtimesettings.Store) auth.GeneralSessionLifetimeSource {
	return func(ctx context.Context, tx pgx.Tx) (auth.GeneralSessionLifetimes, error) {
		source, err := settings.ReadInTx(ctx, tx, runtimesettings.SessionIdleTimeoutSeconds.Key(), runtimesettings.SessionAbsoluteLifetimeSeconds.Key())
		if err != nil {
			return auth.GeneralSessionLifetimes{}, err
		}
		idle, err := runtimesettings.SessionIdleTimeoutSeconds.Get(ctx, source)
		if err != nil {
			return auth.GeneralSessionLifetimes{}, err
		}
		absolute, err := runtimesettings.SessionAbsoluteLifetimeSeconds.Get(ctx, source)
		if err != nil {
			return auth.GeneralSessionLifetimes{}, err
		}
		return auth.GeneralSessionLifetimes{Idle: runtimesettings.Seconds(idle), Absolute: runtimesettings.Seconds(absolute)}, nil
	}
}

// installGeneralSessionLifetimes puts the session lifetimes set in Settings in
// force for the whole process. Composition calls it before any route
// is served.
func installGeneralSessionLifetimes(settings *runtimesettings.Store) {
	auth.UseGeneralSessionLifetimes(generalSessionLifetimesSource(settings))
}

// maintenanceLiveSchedules gives the maintenance scheduler the cadence and
// batch an Owner saved for the transient-state and quota jobs, read when the
// scheduler claims, completes or waits (#1691). A setting that cannot be read
// is an error, which leaves the protocol schedule in force.
func maintenanceLiveSchedules(settings runtimesettings.Source) maintenance.LiveScheduleSource {
	return func(ctx context.Context, domain maintenance.Domain) (maintenance.Schedule, bool, error) {
		switch domain {
		case maintenance.DomainTransient:
			cadence, err := runtimesettings.MaintenanceTransientCadenceSeconds.Get(ctx, settings)
			if err != nil {
				return maintenance.Schedule{}, false, err
			}
			batch, err := runtimesettings.MaintenanceTransientBatchSize.Get(ctx, settings)
			if err != nil {
				return maintenance.Schedule{}, false, err
			}
			return maintenance.Schedule{Domain: domain, Cadence: runtimesettings.Seconds(cadence), BatchSize: int(batch)}, true, nil // #nosec G115 -- bounded by the setting.
		case maintenance.DomainQuota:
			cadence, err := runtimesettings.MaintenanceQuotaCadenceSeconds.Get(ctx, settings)
			if err != nil {
				return maintenance.Schedule{}, false, err
			}
			batch, err := runtimesettings.MaintenanceQuotaBatchSize.Get(ctx, settings)
			if err != nil {
				return maintenance.Schedule{}, false, err
			}
			return maintenance.Schedule{Domain: domain, Cadence: runtimesettings.Seconds(cadence), BatchSize: int(batch)}, true, nil // #nosec G115 -- bounded by the setting.
		}
		return maintenance.Schedule{}, false, nil
	}
}
