package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appinstall"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/filevault"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/onboarding"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/appletrust"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/titles"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/signingendpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
	"github.com/m7kni/brewmdm-control-plane/internal/storemarker"
)

func newMDMCommandConsoleRuntime(process config.Config, pool *pgxpool.Pool, sessions *auth.Store) (*httpapi.MDMInventoryRoutesConfig, *httpapi.MDMApplicationRoutesConfig, error) {
	if process.MDM == nil {
		return nil, nil, nil
	}
	queries := inventory.NewService(pool)
	applications, err := newMDMApplicationService(process, pool)
	if err != nil {
		return nil, nil, err
	}
	return &httpapi.MDMInventoryRoutesConfig{Sessions: sessions, Service: queries, ExpectedOrigin: process.PublicOrigin},
		&httpapi.MDMApplicationRoutesConfig{Sessions: sessions, Service: applications, ExpectedOrigin: process.PublicOrigin, ManifestBytes: 1 << 20}, nil
}

// newMDMApplicationService is the one enterprise application producer
// configuration: one-off deliveries and catalogue deliveries share it.
func newMDMApplicationService(process config.Config, pool *pgxpool.Pool) (*appinstall.Service, error) {
	applications, err := appinstall.NewService(pool, process.MDMDeviceOrigin())
	if err != nil {
		return nil, err
	}
	applications.WithAgentPackageDeclarations(declarative.NewPostgresEngine(pool, false).WithStatusSubscriptionsEnabled(true))
	return applications, nil
}

// packageCatalogueDirectory holds the signed package catalogue's verified
// package bytes, under the server's data directory. The image creates it
// 0700 for the server's user (Dockerfile); a deployment that keeps catalogue
// bytes across containers binds durable storage there.
const packageCatalogueDirectory = "/var/lib/brewmdm/package-catalogue"

// Keep the fetch origin beside the service configured to issue URLs for it.
// Both are fixed for the lifetime of the serving process.
type hostedPackageCatalogue struct {
	*pkgcatalogue.Service
	origin string
	store  *pkgcatalogue.Store
	marker storemarker.Identity
}

// newMDMPackageCatalogueRuntime mounts the signed package catalogue with
// admission and delivery on wherever MDM is (#1606): package storage in
// storeDir, Apple's built-in Developer ID trust roots, and as approved
// publishers the shipped titles' teams plus the Owner's list in Settings,
// read at each use. The native producer delivers stable vendor revisions from
// the vendor, and other revisions from the device origin.
// Storage that cannot be opened stops the server from starting.
func newMDMPackageCatalogueRuntime(process config.Config, pool *pgxpool.Pool, custody *brewcrypto.InstanceDEKManager, storeDir string, requests pkgcatalogue.SelfServiceAdmission) (*hostedPackageCatalogue, error) {
	if process.MDM == nil {
		return nil, nil
	}
	if pool == nil || custody == nil {
		return nil, errors.New("MDM package catalogue storage or delivery signing unavailable")
	}
	service, err := pkgcatalogue.NewService(pool)
	if err != nil {
		return nil, err
	}
	service.SetPatcherReportingAuthority(pkgcatalogue.PatcherTitleGrants)
	if err := os.MkdirAll(storeDir, 0o700); err != nil {
		return nil, fmt.Errorf("MDM package catalogue storage %s: %w", storeDir, err)
	}
	store, err := pkgcatalogue.NewStore(storeDir)
	if err != nil {
		return nil, fmt.Errorf("MDM package catalogue storage %s must be a private directory: %w", storeDir, err)
	}
	shipped, err := titles.PublisherTeams()
	if err != nil {
		return nil, err
	}
	policy, err := appletrust.Policy(shipped)
	if err != nil {
		return nil, err
	}
	if err := service.EnableAdmission(store, policy); err != nil {
		return nil, err
	}
	settings := runtimeSettingsSource(pool)
	service.SetOwnerPublisherTeams(func(ctx context.Context) ([]string, error) {
		return runtimesettings.ApprovedPublisherTeams.Get(ctx, settings)
	})
	applications, err := newMDMApplicationService(process, pool)
	if err != nil {
		return nil, err
	}
	if err := service.EnableVendorDelivery(applications, inventory.NewService(pool)); err != nil {
		return nil, err
	}
	// A Mac fetches these with no identity of its own, so they sit on the device origin, where
	// nothing asks it to sign in.
	origin := process.MDMDeviceOrigin()
	if err := service.EnableHostedDelivery(origin, custody); err != nil {
		return nil, err
	}
	if err := service.EnableSelfService(requests); err != nil {
		return nil, err
	}
	return &hostedPackageCatalogue{Service: service, origin: origin, store: store, marker: store.Marker()}, nil
}

func newMDMDeclarationConsoleRuntime(process config.Config, pool *pgxpool.Pool, sessions *auth.Store, custody *brewcrypto.InstanceDEKManager, assetCipher *brewcrypto.HostedAssetCipher) (*httpapi.MDMDeclarationRoutesConfig, error) {
	if process.MDM == nil {
		return nil, nil
	}
	if pool == nil || sessions == nil {
		return nil, errors.New("MDM declaration storage or browser sessions unavailable")
	}
	service := declarative.NewOperatorService(pool, audit.NewPostgresAppender(), true, process.MDM.AssetOrigin).WithStatusSubscriptionsEnabled(true)
	if service == nil {
		return nil, errors.New("MDM declaration operator unavailable")
	}
	if custody != nil {
		service.WithProtectedValueCustody(custody)
	}
	service.WithHostedAssetCipher(assetCipher)
	return &httpapi.MDMDeclarationRoutesConfig{Sessions: sessions, Authority: service, Service: service, ExpectedOrigin: process.PublicOrigin}, nil
}

// Read authentication is constructed from this same installation pool by the
// HTTP adapter, never from a separately supplied tenant/session collaborator.
func newMDMDeclarationsReadConsoleRuntime(process config.Config, pool *pgxpool.Pool) (*httpapi.MDMDeclarationsReadRoutesConfig, error) {
	if process.MDM == nil {
		return nil, nil
	}
	if pool == nil {
		return nil, errors.New("MDM declaration read storage unavailable")
	}
	return &httpapi.MDMDeclarationsReadRoutesConfig{Pool: pool, ExpectedOrigin: process.PublicOrigin, MaximumItems: 100}, nil
}

// newMDMBuilderConsoleRuntime mounts the frozen configuration-builder schema
// reads wherever MDM is configured, on the same installation pool and origin
// as the declarations read.
func newMDMBuilderConsoleRuntime(process config.Config, pool *pgxpool.Pool) (*httpapi.MDMBuilderRoutesConfig, error) {
	if process.MDM == nil {
		return nil, nil
	}
	if pool == nil {
		return nil, errors.New("MDM builder read storage unavailable")
	}
	return &httpapi.MDMBuilderRoutesConfig{Pool: pool, ExpectedOrigin: process.PublicOrigin}, nil
}

func newMDMConsoleRuntime(process config.Config, pool *pgxpool.Pool, envelope *brewcrypto.InstanceDEKManager, sessions *auth.Store, layer profiles.LayerProfileAdapter) (*httpapi.MDMProfileRoutesConfig, *httpapi.MDMPushOnboardingRoutesConfig, error) {
	credential := mdmCustomerBearer{}
	if process.MDM != nil {
		credential.reference = process.MDM.SigningBearerReference
	}
	custody, err := onboarding.NewPostgresCustody(pool, envelope)
	if err != nil {
		return nil, nil, err
	}
	settings := runtimeSettingsSource(pool)
	signer, err := onboarding.NewLiveSigningClient(func(ctx context.Context) (string, error) {
		return runtimesettings.ReadMDMPushSigningEndpoint(ctx, settings)
	}, mdmSigningHTTPClient(http.DefaultTransport), credential)
	if err != nil {
		return nil, nil, err
	}
	service, err := httpapi.NewMDMPushOnboardingService(pool, custody, signer)
	if err != nil {
		return nil, nil, err
	}
	wizard := &httpapi.MDMPushOnboardingRoutesConfig{Sessions: sessions, Service: service, ExpectedOrigin: process.PublicOrigin,
		Readiness: func(ctx context.Context, status onboarding.Status) onboarding.Readiness {
			// Inspect the host provision only. Do not read the bearer or call
			// the signer from the status endpoint.
			info, err := os.Stat(credential.reference)
			readiness := onboarding.Readiness{SigningCredentialAvailable: err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0077 == 0 && info.Size() > 0 && info.Size() <= 512}
			if status.Certificate != nil && status.Certificate.Status == "active" {
				_, err := custody.Load(ctx)
				readiness.PushCredentialReady = err == nil
			}
			return readiness
		},
	}
	if process.MDM == nil {
		return nil, wizard, nil
	}
	uploadLimit := adminapi.MustMDMSettingsLimitsV1().ProfileUploadBytes
	validator, err := profiles.NewValidator(int(uploadLimit)) // #nosec G115 -- the limits reader bounds ProfileUploadBytes to 16 MiB.
	if err != nil {
		return nil, nil, err
	}
	profileStore := profiles.NewPostgresStore(pool, audit.NewPostgresAppender(), profileRoutingConfig(process)).WithDispatchCustody(envelope)
	profileService, err := profiles.NewService(profileStore, validator)
	if err != nil {
		return nil, nil, err
	}
	// Profile layering ships on with MDM; main always composes the adapter.
	if layer != nil {
		profileService.SetLayerAdapter(layer)
	}
	if process.MDM.FileVaultEscrowEnabled {
		// The first FileVault editor save creates escrow epoch 1, sealed under
		// the instance DEK (r2.1 section 2.1); there is no other creator.
		keys, err := filevault.NewEscrowKeyService(envelope)
		if err != nil {
			return nil, nil, err
		}
		profileService.SetFileVaultEscrowKeys(keys)
	}
	return &httpapi.MDMProfileRoutesConfig{Sessions: sessions, Service: profileService, ExpectedOrigin: process.PublicOrigin, UploadBytes: uploadLimit, FileVaultPool: pool, FileVaultEscrowEnabled: process.MDM.FileVaultEscrowEnabled}, wizard, nil
}

func setMDMHostReadiness(wizard *httpapi.MDMPushOnboardingRoutesConfig, host *config.MDMConfig, deviceReady, assetKeyLoaded bool) {
	read := wizard.Readiness
	wizard.Readiness = func(ctx context.Context, status onboarding.Status) onboarding.Readiness {
		readiness := read(ctx, status)
		readiness.AssetOriginConfigured = host != nil && host.AssetOrigin != ""
		readiness.HostedAssetKeyLoaded = assetKeyLoaded
		readiness.SCEPAuthorityReady = deviceReady
		return readiness
	}
}

func mdmSigningHTTPClient(transport http.RoundTripper) *http.Client {
	return &http.Client{Transport: mdmSigningTransport{base: transport, vendor: obs.OutboundTransport(transport)}, Timeout: 30 * time.Second}
}

type mdmSigningTransport struct{ base, vendor http.RoundTripper }

func (transport mdmSigningTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	if request.URL.String() == signingendpoint.Default {
		return transport.vendor.RoundTrip(request)
	}
	// Keep the vendor's existing trace boundary. An override may name a
	// private service, so do not propagate trace identity or export its host.
	return transport.base.RoundTrip(request)
}

// An absent genuine customer credential refuses signing. It never creates an
// enterprise registry entry or substitutes another customer identity.
type mdmCustomerBearer struct{ reference string }

func (bearer mdmCustomerBearer) Bearer(ctx context.Context) (string, error) {
	if ctx.Err() != nil || bearer.reference == "" {
		return "", onboarding.ErrSigningUnavailable
	}
	file, err := os.Open(bearer.reference) // #nosec G304 -- canonical configured reference, private regular file checked below.
	if err != nil {
		return "", onboarding.ErrSigningUnavailable
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		return "", onboarding.ErrSigningUnavailable
	}
	raw, err := io.ReadAll(io.LimitReader(file, 513))
	if err != nil || len(raw) == 0 || len(raw) > 512 {
		return "", errors.New("MDM customer credential unavailable")
	}
	defer clear(raw)
	return string(raw), nil
}
