package main

import (
	"context"
	"crypto/rand"
	"errors"
	"net/http"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/clientaddr"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/customrole"
	"github.com/m7kni/brewmdm-control-plane/internal/email"
	"github.com/m7kni/brewmdm-control-plane/internal/maintenance"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/oidc"
	"github.com/m7kni/brewmdm-control-plane/internal/quota"
	"github.com/m7kni/brewmdm-control-plane/internal/report"
	"github.com/m7kni/brewmdm-control-plane/internal/retention"
	"github.com/m7kni/brewmdm-control-plane/internal/retentionpolicy"
)

// The services of the OIDC-only composition (#1669, slice 4 of the external
// identity provider design #1656) that the retired authenticators share with
// the rest of the server: startup-bound sign-in and its admission quota, report
// mail and its recipient quota, the admission quota status, and database
// maintenance and its health. They are built without a passkey service, an
// emailed-link, invitation or recovery service, or the delivery database pool.

// oidcOnlyDependencies are the shared values runServer already has.
type oidcOnlyDependencies struct {
	pool *pgxpool.Pool
	// process supplies the public origin, the mail sender identity and whether
	// the Apple MDM role is on. No retired key is read from it.
	process      config.Config
	trust        config.OIDCStartupTrust
	mailQuotaKey config.MailQuotaKey
	instanceID   uuid.UUID
	// identities opens report contacts; contactCipher seals the ones a verified
	// sign-in brings.
	identities       *brewcrypto.InstanceDEKManager
	contactCipher    *brewcrypto.TxCipherFactory
	sessions         *auth.Store
	appender         audit.Appender
	emailSender      email.Sender
	emailConfig      email.Config
	providerHTTP     *http.Client
	quotaMaintenance *quota.Controller
	retentionPolicy  *retention.RuntimePolicyService
	// The device metadata task and its schedule are set together or not at all.
	externalMetadataTask     maintenance.Task
	externalMetadataSchedule *maintenance.Schedule
}

type oidcOnlyServices struct {
	signInWatch       *signInWatch
	oidc              *oidc.HTTPRoutesConfig
	quota             *quota.HTTPHandler
	maintenance       *maintenance.Runtime
	maintenanceHealth *maintenance.HTTPHandler
	reportDelivery    *report.DigestDispatcher
	customRoles       *customrole.Service
}

// newOIDCOnlyServices validates local mail inputs before any startup trust can
// be persisted. Startup still refuses a conflicting binding or a populated
// unbound database.
func newOIDCOnlyServices(ctx context.Context, dependencies oidcOnlyDependencies) (oidcOnlyServices, error) {
	pool, process, sessions := dependencies.pool, dependencies.process, dependencies.sessions
	if ctx == nil || pool == nil || sessions == nil || dependencies.appender == nil || dependencies.identities == nil || dependencies.contactCipher == nil ||
		dependencies.emailSender == nil || dependencies.providerHTTP == nil || dependencies.quotaMaintenance == nil || dependencies.retentionPolicy == nil || dependencies.instanceID == uuid.Nil {
		return oidcOnlyServices{}, errors.New("OIDC-only service dependencies are unavailable")
	}
	trust, err := oidc.NewStartupTrust(dependencies.trust)
	if err != nil {
		return oidcOnlyServices{}, err
	}

	mailQuotaKey := dependencies.mailQuotaKey.Material()
	defer clear(mailQuotaKey)
	recipientQuotaKey, err := email.DeriveRecipientQuotaKey(mailQuotaKey, dependencies.instanceID[:])
	if err != nil {
		return oidcOnlyServices{}, err
	}
	defer clear(recipientQuotaKey)
	accountQuota, err := quota.NewAccountController()
	if err != nil {
		return oidcOnlyServices{}, err
	}
	reportDelivery, err := report.NewDigestDispatcher(pool, dependencies.identities, dependencies.emailSender, dependencies.emailConfig.From, process.PublicOrigin, accountQuota, recipientQuotaKey, obs.RecordReportDigestRecipient, dependencies.emailConfig.Enabled)
	if err != nil {
		return oidcOnlyServices{}, err
	}
	reportDelivery.WithContact(employeeContactSource(runtimeSettingsSource(pool)))

	binding, err := oidc.InitializeStartupBinding(ctx, pool, trust, dependencies.providerHTTP, dependencies.appender)
	if err != nil {
		return oidcOnlyServices{}, err
	}
	oidcRoutes, err := newStartupBoundOIDCRoutes(dependencies, binding)
	if err != nil {
		return oidcOnlyServices{}, err
	}

	quotaStatus, err := quota.NewPostgresAdmissionQuotaStatusReader(pool)
	if err != nil {
		return oidcOnlyServices{}, err
	}
	quotaHTTP, err := quota.NewHTTPHandler(quota.HTTPConfig{Sessions: sessions, OwnerAuthorizer: quota.NewPostgresOwnerAuthorizer(pool), Status: quotaStatus, ExpectedOrigin: process.PublicOrigin})
	if err != nil {
		return oidcOnlyServices{}, err
	}

	maintenanceRuntime, err := maintenance.NewRuntime(maintenance.ProtocolRuntimeSettings(), maintenance.RuntimeDependencies{
		Pool: pool, RetentionAppender: audit.NewRetentionMaintenanceAppender(), RetentionPolicy: dependencies.retentionPolicy, ConfiguredRetentionPolicy: retentionpolicy.NewService(pool),
		Quota:                  dependencies.quotaMaintenance,
		ExternalDeviceMetadata: dependencies.externalMetadataTask, ExternalDeviceMetadataSchedule: dependencies.externalMetadataSchedule,
		LiveSchedules: maintenanceLiveSchedules(runtimeSettingsSource(pool)),
	})
	if err != nil {
		return oidcOnlyServices{}, err
	}
	maintenanceHealth, err := maintenance.NewHTTPHandler(maintenance.HTTPConfig{
		Sessions: sessions, Health: maintenance.NewHealthService(pool).WithADESync(process.MDM != nil), ExpectedOrigin: process.PublicOrigin,
	})
	if err != nil {
		return oidcOnlyServices{}, err
	}
	return oidcOnlyServices{
		signInWatch: &signInWatch{
			discovery: oidc.NewDiscoveryAcquirer(dependencies.providerHTTP),
			binding:   trust.Binding,
			reference: trust.ClientSecret,
		},
		oidc: oidcRoutes, quota: quotaHTTP, maintenance: maintenanceRuntime, maintenanceHealth: maintenanceHealth, reportDelivery: reportDelivery, customRoles: customrole.NewService(pool, dependencies.appender),
	}, nil
}

// newStartupBoundOIDCRoutes composes sign-in on the startup binding, with the
// shared OIDC admission quota, revisioned admission policy and report contact
// projection.
func newStartupBoundOIDCRoutes(dependencies oidcOnlyDependencies, binding *oidc.StartupBinding) (*oidc.HTTPRoutesConfig, error) {
	admission, err := quota.NewOIDCAdmissionController()
	if err != nil {
		return nil, err
	}
	factory, err := oidc.NewStartupBoundAuthenticationFactory(binding, dependencies.pool, rand.Reader, dependencies.providerHTTP, oidc.NewAuthGeneralSessionMinter(rand.Reader), dependencies.appender, oidcStartAdmission{controller: admission, sources: clientaddr.NewLimiter(signInStartsPerSource, signInStartWindowSeconds, signInStartSources)})
	if err != nil {
		return nil, err
	}
	factory.WithContactCipher(dependencies.contactCipher)
	return &oidc.HTTPRoutesConfig{
		Sessions:            dependencies.sessions,
		Configuration:       oidc.NewPostgresHTTPConfiguration(dependencies.pool),
		Authentication:      factory,
		Admission:           oidc.NewPostgresAdmission(dependencies.pool, dependencies.appender),
		ExpectedOrigin:      dependencies.process.PublicOrigin,
		SuccessRedirectPath: "/",
	}, nil
}
