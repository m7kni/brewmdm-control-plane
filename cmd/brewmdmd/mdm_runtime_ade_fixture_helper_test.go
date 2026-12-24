package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adesync"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrol"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/onboarding"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

type runtimeADEFixture struct {
	h       *testdb.Harness
	pool    *pgxpool.Pool
	manager *brewcrypto.InstanceDEKManager
	factory *brewcrypto.TxCipherFactory
	prep    mdmPreparations
	process config.Config
	server  *httptest.Server
	routes  *httpapi.MDMRoutesConfig
	router  http.Handler
	wire    ade.ClientConfig
}

func newRuntimeADEFixture(t *testing.T) *runtimeADEFixture {
	t.Helper()
	return newRuntimeADEFixtureForProfile(t, "macos", ade.ProfileDefinition{ProfileName: "Operator configured profile"}, time.Hour, nil)
}

func newRuntimeADEFixtureForProfile(t *testing.T, platform string, definition ade.ProfileDefinition, tokenLifetime time.Duration, renewal *returnRenewalTrace, additionalSerials ...string) *runtimeADEFixture {
	t.Helper()
	serials := append([]string{"SERIAL"}, additionalSerials...)
	assignments := make(map[string]string, len(serials))
	for _, serial := range serials {
		assignments[serial] = "SUCCESS"
	}
	assigned, err := json.Marshal(map[string]any{"profile_uuid": "profile", "devices": assignments})
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	f := &runtimeADEFixture{h: startLedgerSchemaHarness(t)}
	cfg := f.h.ApplicationPool().Config().Copy()
	cfg.MaxConns = 1
	cfg.MinConns = 0
	if renewal != nil {
		cfg.ConnConfig.Tracer = renewal
	}
	f.pool, err = pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(f.pool.Close)
	var instance string
	if err := f.pool.QueryRow(ctx, `SELECT instance_id::text FROM brewmdm_instance_identity WHERE singleton`).Scan(&instance); err != nil {
		t.Fatal(err)
	}
	keys, err := brewcrypto.NewStaticKeyCustody(brewcrypto.WrappingKey{Version: 1, Material: bytes.Repeat([]byte{0x55}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	f.manager, err = brewcrypto.NewInstanceDEKManager(instance, brewcrypto.NewEnvelopeStore(f.pool), keys, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.manager.Prepare(ctx); err != nil {
		t.Fatal(err)
	}
	f.factory, err = brewcrypto.NewTxCipherFactory(instance, keys)
	if err != nil {
		t.Fatal(err)
	}
	directory := filepath.Join(t.TempDir(), "hierarchy")
	if err := enrol.BootstrapHierarchy(directory); err != nil {
		t.Fatal(err)
	}
	f.process = config.Config{PublicOrigin: "https://control.example.invalid", MDM: &config.MDMConfig{SCEPCASecretReference: filepath.Join(directory, "runtime.json"), SCEPCASecretVersion: "1"}}
	f.prep, err = newMDMPreparations(f.process, f.pool, f.factory)
	if err != nil {
		t.Fatal(err)
	}
	seedCtx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	tokenCustody, err := ade.NewPreparedTokenCustody(f.pool, f.prep.credentials)
	if err != nil {
		t.Fatal(err)
	}
	wire := ade.ClientConfig{UserAgent: "BrewMDM offline runtime fixture", Transport: lifecycleTransportFixture(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host != "mdmenrollment.apple.com" || r.URL.Scheme != "https" {
			t.Fatal("fixture egress refused")
		}
		body := ""
		switch r.URL.Path {
		case "/session":
			body = `{"auth_session_token":"synthetic"}`
		case "/account":
			body = `{"server_uuid":"server","server_name":"synthetic","admin_id":"synthetic"}`
			if renewal != nil {
				body = `{"server_uuid":"server","server_name":"synthetic","admin_id":"synthetic","org_id":"fixture-org"}`
			}
		case "/profile/devices":
			body = string(assigned)
		default:
			t.Fatal("unexpected fixture endpoint")
		}
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}, nil
	})}
	f.wire = wire
	token := runtimeADEToken(t, tokenLifetime)
	defer clear(token)
	if err := tokenCustody.Import(seedCtx, token, "", wire); err != nil {
		t.Fatal(err)
	}
	coordinate, err := tokenCustody.Coordinates(seedCtx)
	if err != nil {
		t.Fatal(err)
	}
	client, err := ade.NewClient(wire, tokenCustody)
	if err != nil {
		t.Fatal(err)
	}
	defer client.ClearCredential()
	if err := client.BindCredential(seedCtx, coordinate); err != nil {
		t.Fatal(err)
	}
	store, err := adesync.NewPostgresStore(f.pool)
	if err != nil {
		t.Fatal(err)
	}
	binding := adesync.Binding{ServerID: "server", CredentialVersion: coordinate.Version}
	readback := func() {
		tx, err := store.BeginSync(seedCtx, binding)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Close(seedCtx)
		if err := tx.Reset(seedCtx); err != nil {
			t.Fatal(err)
		}
		p, s := "profile", ade.ProfileStatus("assigned")
		devices := make([]ade.Device, 0, len(serials))
		for _, serial := range serials {
			devices = append(devices, ade.Device{SerialNumber: serial, ProfileUUID: &p, ProfileStatus: &s})
		}
		if err := tx.Apply(seedCtx, devices, time.Now()); err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(seedCtx, adesync.Cursor{Value: "runtime-readback", ObservedAt: time.Now()}); err != nil {
			t.Fatal(err)
		}
	}
	readback()
	if err := store.PutDefinedProfile(seedCtx, binding, "profile", adesync.Target{Platform: platform, Major: 27}, definition); err != nil {
		t.Fatal(err)
	}
	sync, err := adesync.New(client, store, binding, f.process.PublicOrigin)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sync.Assign(seedCtx, "profile", serials); err != nil {
		t.Fatal(err)
	}
	readback()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "synthetic runtime push", ExtraNames: []pkix.AttributeTypeAndValue{{Type: asn1.ObjectIdentifier{0, 9, 2342, 19200300, 100, 1, 1}, Value: runtimeADEPushTopic}}}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(keyDER)
	push, err := onboarding.NewPostgresCustody(f.h.ApplicationPool(), f.manager)
	if err != nil {
		t.Fatal(err)
	}
	if err := push.ImportExisting(seedCtx, keyDER, der, runtimeADEPushTopic, "synthetic account"); err != nil {
		t.Fatal(err)
	}
	f.mount(t)
	return f
}

func runtimeADEToken(t *testing.T, lifetime time.Duration) []byte {
	t.Helper()
	token, err := json.Marshal(map[string]string{"consumer_key": "synthetic", "consumer_secret": "synthetic", "access_token": "synthetic", "access_secret": "synthetic", "access_token_expiry": time.Now().Add(lifetime).UTC().Format(time.RFC3339Nano)})
	if err != nil {
		t.Fatal(err)
	}
	return token
}

const runtimeADEPushTopic = "com.apple.mgmt.runtime-ade"

func (f *runtimeADEFixture) mount(t *testing.T, secrets ...command.SecretMaterialiser) {
	t.Helper()
	process := f.process
	routes, err := newMDMRuntime(process, f.pool, f.manager, f.prep.core, f.prep.credentials, f.prep.escrow, f.prep.verifier, nil, secrets...)
	if err != nil {
		t.Fatal(err)
	}
	lifecycle, err := newMDMEnrolmentLifecycleRuntime(process, f.pool, f.manager, auth.NewStore(f.pool), routes, f.prep.core)
	if err != nil {
		t.Fatal(err)
	}
	router, err := httpapi.NewRouter(httpapi.RouterConfig{ReleaseVersion: "test", Ready: databaseReadiness{pool: f.pool}, MDM: routes, MDMEnrolmentLifecycle: lifecycle})
	if err != nil {
		t.Fatal(err)
	}
	if f.server != nil {
		f.server.Close()
	}
	f.router = router
	f.server = httptest.NewServer(router)
	t.Cleanup(f.server.Close)
	f.routes = routes
}
