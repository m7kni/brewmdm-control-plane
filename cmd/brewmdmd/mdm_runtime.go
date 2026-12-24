package main

import (
	"context"
	"crypto/x509"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/accountdriven"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adebridge"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/capture"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/checkin"
	mdmcommand "github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrol"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/filevault"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/machineinfo"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/thirdpartypatcher"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/oidc"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
)

var errMDMSCEPCustodyUnavailable = errors.New("MDM SCEP issuing authority unavailable")

func mdmDeviceInfrastructureConfigured(host *config.MDMConfig) bool {
	return host != nil && host.AssetOrigin != "" && host.SCEPCASecretReference != "" && host.SCEPCASecretVersion != ""
}

func unavailableMDMDeviceRoutes() *httpapi.MDMRoutesConfig {
	unavailable := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusServiceUnavailable)
	})
	return &httpapi.MDMRoutesConfig{Watch: unavailable, ADE: unavailable, CheckIn: unavailable, Connect: unavailable, SCEP: unavailable, ACME: unavailable}
}

func newMDMRuntime(process config.Config, pool *pgxpool.Pool, manager *brewcrypto.InstanceDEKManager, core *adebridge.BridgeCore, credentials *ade.CredentialPreparation, escrow *checkin.EscrowPreparation, machineInfoVerifier *machineinfo.Verifier, authentication oidc.HTTPAuthenticationFactory, secrets ...mdmcommand.SecretMaterialiser) (*httpapi.MDMRoutesConfig, error) {
	return newMDMRuntimeWithOptionalPackages(process, pool, manager, core, credentials, escrow, machineInfoVerifier, authentication, nil, secrets...)
}

func newMDMRuntimeWithOptionalPackages(process config.Config, pool *pgxpool.Pool, manager *brewcrypto.InstanceDEKManager, core *adebridge.BridgeCore, credentials *ade.CredentialPreparation, escrow *checkin.EscrowPreparation, machineInfoVerifier *machineinfo.Verifier, authentication oidc.HTTPAuthenticationFactory, optionalPackages declarative.OptionalPackageMaterialiser, secrets ...mdmcommand.SecretMaterialiser) (*httpapi.MDMRoutesConfig, error) {
	if process.MDM == nil {
		return nil, nil
	}
	// Pure graph validation precedes material I/O. Equal policy is not SAME
	// verifier lineage; do not create a second verifier here.
	if pool == nil || manager == nil || credentials == nil || !credentials.MatchesConfiguration(pool, credentials.InstanceID()) || !core.MatchesPool(pool) || !core.MatchesPreparation(credentials) || !core.MatchesVerifier(machineInfoVerifier) || !escrow.MatchesConfiguration(pool, credentials.InstanceID()) {
		return nil, errors.New("MDM storage unavailable")
	}
	issuerConfig, adeEnrolment, err := mdmADEProfileConfig(process)
	if err != nil {
		return nil, err
	}
	warnLegacyADEProfileUUID(process, slog.Default())
	identities, err := enrol.NewADEIdentityStore(pool, core, credentials)
	if err != nil {
		return nil, err
	}
	authority, err := enrol.LoadAuthority(process.MDM.SCEPCASecretReference, process.MDM.SCEPCASecretVersion, identities)
	if err != nil {
		return nil, errors.Join(errMDMSCEPCustodyUnavailable, err)
	}
	external, err := bindExternalEnrolmentIssuer(process, pool, manager, identities)
	if err != nil {
		return nil, err
	}
	authority.External = external
	verifier, err := mdm.NewSignatureVerifier(config.DefaultMDMSignatureSkew)
	if err != nil {
		return nil, err
	}
	service, err := checkin.NewADEPostgresService(pool, core, credentials, escrow)
	if err != nil {
		return nil, err
	}
	service.RequireIssuedIdentity()
	settings := runtimeSettingsSource(pool)
	service.WithAutomaticRelease(true)
	service.WithProfileHold(true)
	service.WithAutomaticReleaseSource(adeAutomaticReleaseTxSource(settings))
	if queuer := accountConfigurationQueuer(secrets); queuer != nil {
		service.WithAccountConfiguration(queuer)
	}
	patcherReviews, err := thirdpartypatcher.NewService(pool, nil)
	if err != nil {
		return nil, err
	}
	profileStore := profiles.NewPostgresStore(pool, audit.NewPostgresAppender(), profileRoutingConfig(process)).WithPatcherReview(patcherReviews.NeedsReviewTx)
	declarations := declarative.NewPostgresEngine(pool, true, process.MDM.AssetOrigin).WithStatusSubscriptionsEnabled(true).WithProfileStatusObserver(profileStore.ObserveDeclarationStatus).WithOptionalPackageMaterialiser(optionalPackages)
	if manager != nil {
		declarations = declarations.WithProtectedValueCustody(manager).WithVariableEmailOpener(manager)
	}
	service.WithDeclarativeEngine(declarations)
	startupContext, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := filevault.CheckLegacyRawSecrets(startupContext, pool, process.MDM.FileVaultEscrowEnabled); err != nil {
		return nil, err
	}
	ingestor, err := filevault.NewIngestService(manager, process.MDM.FileVaultEscrowEnabled)
	if err != nil {
		return nil, err
	}
	// The customer image does not compose evidence capture, even if a caller
	// constructs the process config without the environment loader.
	var evidenceCapture *capture.Capture
	if capture.LabBuild() {
		evidenceCapture, err = capture.New(process.MDM.Capture, pool)
		if err != nil {
			return nil, err
		}
	}
	renewal := enrol.NewIdentityRenewal(pool, authority, mdmEnrollmentSigner{authority}, firstSecretMaterialiser(secrets))
	pollGuard := automaticDeclarativePollGuard(declarations, settings, adeReleasePollGuard(profileStore.GuardQueuedCommands, service.ReleaseHeldDeviceConfigured))
	appSessions, err := newAppSessions(pool, manager, settings)
	if err != nil {
		return nil, err
	}
	routes := &httpapi.MDMRoutesConfig{
		SCEP:    &mdmSCEPHandler{authority: authority, core: core, renewal: renewal},
		CheckIn: mdmOperationHandler(mdm.WatchCheckIns(pool, checkin.NewHandler(checkin.HandlerConfig{Verifier: issuedMDMVerifier{verifier, identities}, Service: service, Capture: evidenceCapture}))),
		Connect: mdm.WatchCheckIns(pool, mdmcommand.NewHandler(mdmcommand.HandlerConfig{Verifier: issuedMDMVerifier{verifier, identities}, Service: mdmcommand.NewPostgresQueue(pool, profileStore.ObserveCommandResult).WithProfilePollGuard(pollGuard).WithFileVaultIngestor(ingestor).WithCapture(evidenceCapture).WithRequireIssuedIdentity(true).WithADEReturnAuthority(core, credentials, process.MDMDeviceOrigin()).WithLocationRetentionSource(locationRetentionTxSource(settings)).WithActivationLockCustody(manager).WithSecretMaterialiser(renewal).WithVariableEmailOpener(manager).WithProfileDispatchCustody(manager).WithDynamicAppRemovalEvaluator(groups.DynamicAppRemovalCurrent).WithServerAppConfiguration(managementAppConfigurationSource(settings, process.MDMDeviceOrigin(), appSessions))})),
	}
	if adeEnrolment {
		routes.ACME, err = enrol.NewACMEIssuer(process.MDMDeviceOrigin(), authority, identities, manager)
		if err != nil {
			return nil, err
		}
		issuerConfig.SigningChain = authority.SigningChain()
		minimum, err := enrol.NewADEMinimumOS(pool, credentials, machineInfoVerifier, config.ProductMacOSMinimumOSVersion)
		if err != nil {
			return nil, err
		}
		minimum.WithMinimumSource(adeMinimumSource(settings))
		minimum.WithBetaMinimum(enrol.StoredADEBetaMinimum, manager)
		organisation := enrolmentOrganisationSource(settings)
		accountHandler, err := accountdriven.NewHandler(accountdriven.Config{
			Pool: pool, Manager: manager, Verifier: machineInfoVerifier, Origin: process.MDMDeviceOrigin(),
			Provider: oidc.AccountDrivenProvider{Authentication: authentication, Host: issuerConfig.ServerURL.Host},
			Offer:    accountdriven.SettingsOffer(pool), OfferTx: accountdriven.SettingsOfferTx,
			Issuer: enrol.AccountDrivenIssuer{Profile: issuerConfig, Signer: mdmEnrollmentSigner{authority}, Organization: func(ctx context.Context) string { return organisation(ctx, nil) }, RequiredAppID: func(ctx context.Context) int { return runtimesettings.ManagementAppStoreIDValue(ctx, settings) }},
		})
		if err != nil {
			return nil, err
		}
		routes.AccountDriven = mdmOperationHandler(accountHandler)
		httpConfig := enrol.ADEHTTPConfig{Pool: pool, Core: core, Preparation: credentials, Verifier: machineInfoVerifier, Manager: manager, Profile: issuerConfig, Signer: mdmEnrollmentSigner{authority}, Minimum: minimum, Organization: func(ctx context.Context) string { return organisation(ctx, nil) }}
		psso := adePlatformSSORuntime{pool: pool, preparation: credentials, verifier: machineInfoVerifier,
			settings: settings, authentication: authentication, host: issuerConfig.ServerURL.Host, deviceOrigin: process.MDM.DeviceOrigin != ""}
		httpConfig.PlatformSSOSource = psso.enrolmentGate
		if psso.deviceOrigin {
			routes.ADEPlatformSSOStart = psso.browserHandler(false)
			routes.ADEPlatformSSOCallback = psso.browserHandler(true)
		}
		handler, err := enrol.NewADEHTTPHandler(httpConfig)
		if err != nil {
			return nil, err
		}
		routes.ADE = mdmOperationHandler(handler)
		watchURL := process.MDMDeviceOrigin() + enrol.WatchEnrollmentPath
		service.WithWatchEnrollmentURL(watchURL)
		routes.Watch = mdmOperationHandler(enrol.WatchEnrollmentHandler(httpConfig, watchURL, declarative.WatchPhoneEligible))
		// Web sign-in follows the same effective origin as the published ADE
		// profile and issuer. Platform SSO still requires a separate origin.
		routes.ADEWeb = mdmOperationHandler(enrol.ADEWebHandler(handler, oidc.ADEProvider{Authentication: authentication, Host: issuerConfig.ServerURL.Host}))
	}
	return routes, nil
}

// mdmPollGuard is the command queue's per-poll hook.
type mdmPollGuard = func(context.Context, pgx.Tx, *mdm.TargetMutationScope, uuid.UUID, bool) error

// automaticDeclarativePollGuard enables eligible channels before selecting the next command.
func automaticDeclarativePollGuard(engine *declarative.PostgresEngine, settings *runtimesettings.Store, next mdmPollGuard) mdmPollGuard {
	return func(ctx context.Context, tx pgx.Tx, scope *mdm.TargetMutationScope, enrolment uuid.UUID, idle bool) error {
		if err := engine.EnableAutomatically(ctx, tx, scope, enrolment, func(ctx context.Context, tx pgx.Tx) (bool, error) {
			return runtimesettings.AutomaticDeclarativeEnablement.Get(ctx, settings.InTx(tx))
		}); err != nil {
			return err
		}
		return next(ctx, tx, scope, enrolment, idle)
	}
}

// adeReleasePollGuard runs the profile guard, then re-evaluates a held ADE
// release, so a release follows the fences that poll applied.
func adeReleasePollGuard(profile, release mdmPollGuard) mdmPollGuard {
	return func(ctx context.Context, tx pgx.Tx, scope *mdm.TargetMutationScope, enrolment uuid.UUID, idle bool) error {
		if err := profile(ctx, tx, scope, enrolment, idle); err != nil {
			return err
		}
		return release(ctx, tx, scope, enrolment, idle)
	}
}

// adeReleaseReconciler runs the held-release sweep on the profile reconcile
// tick, so a settled or expired hold needs no timer of its own.
type adeReleaseReconciler struct {
	profileRoutingReconciler
	sweeper interface{ Sweep(context.Context) error }
}

func (reconciler adeReleaseReconciler) Reconcile(ctx context.Context) error {
	profileErr := reconciler.profileRoutingReconciler.Reconcile(ctx)
	sweepErr := ctx.Err()
	if sweepErr == nil {
		sweepErr = reconciler.sweeper.Sweep(ctx)
	}
	if mdm.IsTargetDeferred(sweepErr) && (profileErr == nil || profiles.IsReconcileDeferred(profileErr)) {
		return mdm.ErrTargetDeferred
	}
	if profiles.IsReconcileDeferred(profileErr) {
		// Emit the exact deferral outcome only if the sweep also succeeded.
		if sweepErr == nil {
			if err := ctx.Err(); err != nil {
				return err
			}
			return profileErr
		}
		profileErr = nil
	}
	return errors.Join(profileErr, sweepErr)
}

// The single daemon summary describes the graph actually mounted after router
// assembly, not the URL/secret-bearing configuration. ADE means enrolment only;
// the six deliberately dark owner onboarding routes are not mounted here.
func recordMountedSurfaces(ctx context.Context, process config.Config, routes *httpapi.MDMRoutesConfig) {
	mdmState, adeState, ddmState, assetState := "off", "mdm-disabled", "off", "unconfigured"
	if routes != nil {
		mdmState, adeState, ddmState = "on", "profile-unconfigured", "on"
		if routes.ADE != nil {
			adeState = "mounted"
		}
	}
	if process.MDM != nil && process.MDM.AssetOrigin != "" {
		assetState = "configured"
	}
	obs.Logger(ctx).InfoContext(ctx, "brewmdmd mounted surfaces", "mdm.state", mdmState, "mdm.ade", adeState, "mdm.ddm", ddmState, "mdm.asset-origin", assetState)
}

func profileRoutingConfig(process config.Config) profiles.RoutingConfig {
	if process.MDM == nil {
		return profiles.RoutingConfig{}
	}
	return profiles.RoutingConfig{
		DeclarativeEnabled:            true,
		DDMStatusSubscriptionsEnabled: true,
		ProfileHostReady:              process.MDM.AssetOrigin != "",
		ProfileOrigin:                 process.MDM.AssetOrigin,
		PatcherSendAllowed:            pkgcatalogue.PatcherSendAllowedTx,
	}
}

type issuedMDMVerifier struct {
	signature  *mdm.SignatureVerifier
	identities *enrol.PostgresIdentityStore
}

func (verifier issuedMDMVerifier) VerifyRequest(request *http.Request, body []byte) (*x509.Certificate, error) {
	certificate, err := verifier.signature.VerifyRequest(request, body)
	if err != nil {
		return nil, err
	}
	if err := verifier.identities.AuthorizeIssuedCertificate(request.Context(), certificate); err != nil {
		if errors.Is(err, enrol.ErrIdentityRefused) {
			mdm.CertificateRefused(request)
			return nil, mdm.ErrInvalidMDMSignature
		}
		return nil, err
	}
	return certificate, nil
}

// firstSecretMaterialiser keeps the queue's fail-closed default: with none, a
// command that needs a delivery-time secret is parked, never sent.
func firstSecretMaterialiser(secrets []mdmcommand.SecretMaterialiser) mdmcommand.SecretMaterialiser {
	if len(secrets) == 0 {
		return nil
	}
	return secrets[0]
}
