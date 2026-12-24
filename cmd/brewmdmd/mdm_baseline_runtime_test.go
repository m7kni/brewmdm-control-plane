package main

import (
	"bytes"
	"crypto/rand"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
)

var baselineRoutePaths = []string{
	"/api/v1/mdm/baseline/revisions",
	"/api/v1/mdm/baseline/revisions/2026.10.1/templates/laptop/export",
	"/api/v1/mdm/baseline/revisions/2026.10.1/templates/server/export",
	"/api/v1/mdm/baseline/revisions/2026.10.1/diff/2026.10.1",
	"/api/v1/mdm/baseline/bindings",
}

func TestMDMBaselineRuntimeRoutesResolveOnTheComposedRouter(t *testing.T) {
	limits, err := adminapi.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	pool := lazyUnusedPool(t)
	keys, err := brewcrypto.NewStaticKeyCustody(brewcrypto.WrappingKey{Version: 1, Material: bytes.Repeat([]byte{0x33}, brewcrypto.KeyBytes)})
	if err != nil {
		t.Fatal(err)
	}
	custody, err := brewcrypto.NewInstanceDEKManager("11111111-1111-4111-8111-111111111111", brewcrypto.NewEnvelopeStore(pool), keys, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	process := config.Config{PublicOrigin: "https://example.test", MDM: &config.MDMConfig{}}

	// MDM off: no runtime, and the composed router has no such route.
	off, err := newMDMBaselineRuntime(config.Config{}, pool, custody, &auth.Store{}, limits)
	if err != nil || off != nil {
		t.Fatalf("MDM-off runtime = %v, %v", off, err)
	}
	offRouter, err := httpapi.NewRouter(httpapi.RouterConfig{ReleaseVersion: "test", Ready: readyStub{}, OwnerBaseline: off})
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range baselineRoutePaths {
		if code := probeBaseline(offRouter, path); code != http.StatusNotFound {
			t.Errorf("MDM-off %s = %d, want 404", path, code)
		}
	}

	// MDM on: every route resolves (an unauthenticated owner GET is a 401, not a 404).
	routes, err := newMDMBaselineRuntime(process, pool, custody, &auth.Store{}, limits)
	if err != nil || routes == nil {
		t.Fatalf("runtime = %v, %v", routes, err)
	}
	if routes.Limits.PageItems != limits.PageItems || routes.ExpectedOrigin != process.PublicOrigin {
		t.Fatalf("runtime config = %+v", routes)
	}
	router, err := httpapi.NewRouter(httpapi.RouterConfig{ReleaseVersion: "test", Ready: readyStub{}, OwnerBaseline: routes})
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range baselineRoutePaths {
		if code := probeBaseline(router, path); code == http.StatusNotFound || code == http.StatusMethodNotAllowed {
			t.Errorf("%s did not resolve on the composed router: %d", path, code)
		}
	}
	// A malformed label never reaches the service but still resolves the route.
	if code := probeBaseline(router, "/api/v1/mdm/baseline/revisions/not-a-revision/templates/laptop/export"); code != http.StatusBadRequest {
		t.Errorf("malformed revision = %d, want 400", code)
	}

	// Incomplete wiring is refused rather than mounted half-built.
	for name, build := range map[string]func() (*httpapi.OwnerBaselineRoutesConfig, error){
		"no pool": func() (*httpapi.OwnerBaselineRoutesConfig, error) {
			return newMDMBaselineRuntime(process, nil, custody, &auth.Store{}, limits)
		},
		"no custody": func() (*httpapi.OwnerBaselineRoutesConfig, error) {
			return newMDMBaselineRuntime(process, pool, nil, &auth.Store{}, limits)
		},
		"no sessions": func() (*httpapi.OwnerBaselineRoutesConfig, error) {
			return newMDMBaselineRuntime(process, pool, custody, nil, limits)
		},
		"no limits": func() (*httpapi.OwnerBaselineRoutesConfig, error) {
			return newMDMBaselineRuntime(process, pool, custody, &auth.Store{}, adminapi.Limits{})
		},
	} {
		if routes, err := build(); err == nil || routes != nil {
			t.Errorf("%s: runtime built (%v, %v)", name, routes, err)
		}
	}
}

func probeBaseline(router http.Handler, path string) int {
	request := httptest.NewRequest(http.MethodGet, path, nil)
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Set("Sec-Fetch-Mode", "cors")
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	return response.Code
}

// lazyUnusedPool builds a pool that never connects: the routes under test
// answer before any storage is touched.
func lazyUnusedPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	pool, err := pgxpool.New(t.Context(), "postgres://baseline@127.0.0.1:1/baseline?connect_timeout=1")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return pool
}

// The runtime is only reachable if runServer builds it and hands it to the
// router: reject a tree where either step is missing.
func TestRunServerComposesTheBaselineRuntimeIntoTheRouter(t *testing.T) {
	source, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	text := string(source)
	for _, want := range []string{"newMDMBaselineRuntime(processConfig, applicationPool, waveFour.mdmCustody, ownerSessions, adminLimits)", "OwnerBaseline:            mdmBaseline,"} {
		if !strings.Contains(text, want) {
			t.Errorf("main.go does not contain %q", want)
		}
	}
}
