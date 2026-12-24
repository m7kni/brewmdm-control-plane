package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/config"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/onboarding"
)

func TestMDMCommissioningStartupDoesNotRequireHostedAssetKey(t *testing.T) {
	h, _ := receiptRuntimeFixture(t)
	setFixtureStartupEnvironment(t, h)
	t.Setenv("BREWMDM_MDM_ASSET_ORIGIN", "https://assets.example.test")
	t.Setenv("BREWMDM_MDM_SCEP_CA_SECRET_REFERENCE", filepath.Join(t.TempDir(), "runtime.json"))
	t.Setenv("BREWMDM_MDM_SCEP_CA_SECRET_VERSION", "1")
	const assetKeyReference = "BREWMDM_MDM_ASSET_KEY_REFERENCE"
	t.Setenv(assetKeyReference, "")
	if err := os.Unsetenv(assetKeyReference); err != nil {
		t.Fatal(err)
	}

	// Use the real receipt-authority check just after schema preparation as
	// a stop point. No listeners, identity provider or workers need to start.
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	if _, err := h.AdminPool().Exec(ctx, `GRANT SELECT(response_json) ON public.mdm_update_latest_resolve_receipts TO brewmdm_receipt_maintenance`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := h.AdminPool().Exec(context.Background(), `REVOKE SELECT(response_json) ON public.mdm_update_latest_resolve_receipts FROM brewmdm_receipt_maintenance`); err != nil {
			t.Error(err)
		}
	})
	if err := runServer(ctx); receiptMaintenanceFailureReason(err) != "authority-invalid" {
		t.Fatalf("startup stopped before the receipt-authority check with no hosted asset key: %v", err)
	}
}

func TestFreshSSOOwnerCanReadMDMSetupWithoutDeviceInfrastructure(t *testing.T) {
	assertSSOOwnerMDMSetupUnavailable(t, nil, false, onboarding.Readiness{})
}

func TestFreshSSOOwnerReadsPartialMDMSetupAsUnavailable(t *testing.T) {
	assertSSOOwnerMDMSetupUnavailable(t, &config.MDMConfig{AssetOrigin: "https://assets.example.test"}, false, onboarding.Readiness{AssetOriginConfigured: true})
}

func TestFreshSSOOwnerReadsLoadedAssetKeySeparatelyFromDeviceInfrastructure(t *testing.T) {
	assertSSOOwnerMDMSetupUnavailable(t, nil, true, onboarding.Readiness{HostedAssetKeyLoaded: true})
}

func assertSSOOwnerMDMSetupUnavailable(t *testing.T, host *config.MDMConfig, assetKeyLoaded bool, want onboarding.Readiness) {
	t.Helper()
	ctx := t.Context()
	h := startLedgerSchemaHarness(t)
	pool := h.ApplicationPool()
	idp := newFixtureIdentityProvider(t)
	idp.claims = map[string]map[string]any{oidcOnlySubject: {oidcOnlyClaim: true}}
	instance := oidcOnlyInstance(ctx, t, h)
	keys, err := brewcrypto.NewStaticKeyCustody(brewcrypto.WrappingKey{Version: 1, Material: bytes.Repeat([]byte{0x47}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	envelope, err := brewcrypto.NewInstanceDEKManager(instance.String(), brewcrypto.NewEnvelopeStore(pool), keys, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	console := startFirstOwnerConsole(ctx, t, h, idp, servingEnvironment(idp.server.URL), func(routes *httpapi.RouterConfig) {
		process := config.Config{PublicOrigin: firstOwnerOrigin, MDM: host}
		_, wizard, err := newMDMConsoleRuntime(process, pool, envelope, routes.BrowserSessions, nil)
		if err != nil {
			t.Fatal(err)
		}
		setMDMHostReadiness(wizard, process.MDM, false, assetKeyLoaded)
		routes.MDMOnboarding = wizard
		routes.MDM = unavailableMDMDeviceRoutes()
	})
	owner := console.signIn(oidcOnlySubject)
	var setup onboarding.Status
	if status := console.call(owner, http.MethodGet, "/api/v1/mdm/onboarding/status", "", &setup); status != http.StatusOK {
		t.Fatalf("first SSO Owner could not open Apple MDM setup: %d", status)
	}
	if setup.Certificate != nil || setup.Pending || setup.Readiness == nil || *setup.Readiness != want {
		t.Fatal("setup did not distinguish available and unavailable prerequisites")
	}
	if status := console.browserRequest(owner, http.MethodPut, "/mdm/v1/checkin", "").Code; status != http.StatusServiceUnavailable {
		t.Fatalf("check-in with no issuing authority: %d", status)
	}
}
