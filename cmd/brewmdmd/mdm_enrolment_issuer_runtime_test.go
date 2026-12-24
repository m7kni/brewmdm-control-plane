package main

import (
	"bytes"
	"crypto/rand"
	"crypto/x509"
	"net/http"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrol"
)

// The issuer routes come with MDM and need no other setting.
func TestMDMEnrolmentIssuerRuntimeRoutesResolveOnTheComposedRouter(t *testing.T) {
	pool := lazyUnusedPool(t)
	keys, err := brewcrypto.NewStaticKeyCustody(brewcrypto.WrappingKey{Version: 1, Material: bytes.Repeat([]byte{0x44}, brewcrypto.KeyBytes)})
	if err != nil {
		t.Fatal(err)
	}
	custody, err := brewcrypto.NewInstanceDEKManager("11111111-1111-4111-8111-111111111111", brewcrypto.NewEnvelopeStore(pool), keys, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	process := config.Config{PublicOrigin: "https://example.test", MDM: &config.MDMConfig{}}
	paths := []string{"/api/v1/mdm/enrolment-issuer", "/api/v1/mdm/enrolment-issuer/external/chain", "/api/v1/mdm/enrolment-issuer/external/revocations-due"}

	off, err := newMDMEnrolmentIssuerRuntime(config.Config{}, pool, custody, &auth.Store{})
	if err != nil || off != nil {
		t.Fatalf("MDM-off runtime = %v, %v", off, err)
	}
	on, err := newMDMEnrolmentIssuerRuntime(process, pool, custody, &auth.Store{})
	if err != nil || on == nil || on.ExpectedOrigin != process.PublicOrigin {
		t.Fatalf("runtime = %+v, %v", on, err)
	}
	for name, tc := range map[string]struct {
		routes *httpapi.OwnerEnrolmentIssuerRoutesConfig
		want   int
	}{"MDM off": {off, http.StatusNotFound}, "MDM on": {on, http.StatusUnauthorized}} {
		router, err := httpapi.NewRouter(httpapi.RouterConfig{ReleaseVersion: "test", Ready: readyStub{}, OwnerEnrolmentIssuer: tc.routes})
		if err != nil {
			t.Fatal(err)
		}
		for _, path := range paths {
			if code := probeBaseline(router, path); code != tc.want {
				t.Errorf("%s: %s = %d, want %d", name, path, code, tc.want)
			}
		}
	}

	if routes, err := newMDMEnrolmentIssuerRuntime(process, nil, custody, &auth.Store{}); err == nil || routes != nil {
		t.Errorf("no pool: runtime built (%v, %v)", routes, err)
	}
	if routes, err := newMDMEnrolmentIssuerRuntime(process, pool, nil, &auth.Store{}); err == nil || routes != nil {
		t.Errorf("no custody: runtime built (%v, %v)", routes, err)
	}
	if routes, err := newMDMEnrolmentIssuerRuntime(process, pool, custody, nil); err == nil || routes != nil {
		t.Errorf("no sessions: runtime built (%v, %v)", routes, err)
	}
}

func TestIssuerStatusDescribesTheLoadedBuiltInCA(t *testing.T) {
	t.Parallel()
	authority := &enrol.SCEPAuthority{Certificate: &x509.Certificate{Raw: []byte("issuer")}, Intermediates: []*x509.Certificate{{Raw: []byte("intermediate")}}, Root: &x509.Certificate{Raw: []byte("root")}}
	routes := &httpapi.OwnerEnrolmentIssuerRoutesConfig{}
	describeBuiltInCA(routes, unavailableMDMDeviceRoutes())
	if len(routes.BuiltInChain) != 0 {
		t.Fatal("a server without device handlers describes a built-in CA")
	}
	describeBuiltInCA(routes, &httpapi.MDMRoutesConfig{SCEP: &mdmSCEPHandler{authority: authority}})
	if chain := routes.BuiltInChain; len(chain) != 3 || chain[0] != authority.Certificate || chain[1] != authority.Intermediates[0] || chain[2] != authority.Root {
		t.Fatal("the whole hierarchy of the loaded built-in CA is not described")
	}
	describeBuiltInCA(nil, nil)
}
