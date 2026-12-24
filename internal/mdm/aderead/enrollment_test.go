package aderead

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"io"
	"math/big"
	"net/http"
	"strings"
	"testing"
	"time"

	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adesync"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

type assignmentTransport func(*http.Request) (*http.Response, error)

func (f assignmentTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type assignmentToken struct{}

func (assignmentToken) Load(_ context.Context, c ade.CredentialCoordinates) (*ade.ServerToken, error) {
	return ade.ParseServerToken([]byte(`{"consumer_key":"synthetic","consumer_secret":"synthetic-secret","access_token":"synthetic-access","access_secret":"synthetic-access-secret","access_token_expiry":"2031-01-01T00:00:00Z"}`), c, time.Now())
}

// The console's non-authorizing copy must refuse a retained contradiction,
// even if the later device projection once again names the assigned profile.
func TestAssignmentRefusesContradictingObservation(t *testing.T) {
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	h := testdb.StartWithSchema(t, source)
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	store, err := adesync.NewPostgresStore(h.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	binding := adesync.Binding{ServerID: "server", CredentialVersion: "v1"}
	client, err := ade.NewClient(ade.ClientConfig{UserAgent: "offline fixture", Transport: assignmentTransport(func(r *http.Request) (*http.Response, error) {
		body := `{"profile_uuid":"profile","devices":{"A":"SUCCESS"}}`
		if r.URL.Path == "/session" {
			body = `{"auth_session_token":"synthetic-session"}`
		}
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}, nil
	})}, assignmentToken{})
	if err != nil {
		t.Fatal(err)
	}
	defer client.ClearCredential()
	if err = client.BindCredential(ctx, ade.CredentialCoordinates{Reference: "synthetic", Version: "v1"}); err != nil {
		t.Fatal(err)
	}
	service, err := adesync.New(client, store, binding, "https://control.example.invalid")
	if err != nil {
		t.Fatal(err)
	}
	profile, assigned, other := "profile", ade.ProfileStatus("assigned"), "other"
	page := func(full bool, devices ...ade.Device) {
		t.Helper()
		tx, e := store.BeginSync(ctx, binding)
		if e != nil {
			t.Fatal(e)
		}
		defer tx.Close(ctx)
		if full {
			if e = tx.Reset(ctx); e != nil {
				t.Fatal(e)
			}
		}
		if e = tx.Apply(ctx, devices, time.Now()); e != nil {
			t.Fatal(e)
		}
		if e = tx.Commit(ctx, adesync.Cursor{Value: "cursor", ObservedAt: time.Now()}); e != nil {
			t.Fatal(e)
		}
	}
	current := ade.Device{SerialNumber: "A", ProfileUUID: &profile, ProfileStatus: &assigned}
	page(true, current)
	if err = store.PutDefinedProfile(ctx, binding, profile, adesync.Target{Platform: "macos", Major: 27}, ade.ProfileDefinition{ProfileName: "fixture"}); err != nil {
		t.Fatal(err)
	}
	if _, err = service.Assign(ctx, profile, []string{"A"}); err != nil {
		t.Fatal(err)
	}
	page(false, current)
	read := func(want bool) {
		t.Helper()
		tx, e := h.ApplicationPool().Begin(ctx)
		if e != nil {
			t.Fatal(e)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		var at time.Time
		if e = tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&at); e != nil {
			t.Fatal(e)
		}
		wanted := assignment{serial: "A", profile: profile}
		got, e := (&Service{assignmentAge: time.Hour}).assignments(ctx, &snapshot{tx: tx, at: at, server: "server", version: "v1"}, []assignment{wanted})
		if e != nil || got[wanted] != want {
			t.Fatalf("assignment=%t want=%t err=%v", got[wanted], want, e)
		}
	}
	read(true)
	page(false, ade.Device{SerialNumber: "A", ProfileUUID: &other, ProfileStatus: &assigned}, current)
	read(false)
}

func TestCurrentCertificateRequiresExactIssuedDERAndHalfOpenValidity(t *testing.T) {
	start := time.Date(2026, 10, 21, 12, 0, 0, 0, time.UTC)
	end := start.Add(time.Minute)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: start, NotAfter: end, KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(der)
	original := lineage{current: digest[:], der: der, expiry: &end, issued: true}
	for _, c := range []struct {
		name         string
		at           time.Time
		valid, stale bool
	}{
		{"before-not-before", start.Add(-time.Nanosecond), false, true},
		{"not-before", start, true, false},
		{"just-before-expiry", end.Add(-time.Nanosecond), true, false},
		{"at-expiry", end, false, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			valid, stale := currentCertificate(original, c.at)
			if valid != c.valid || stale != c.stale {
				t.Fatalf("valid=%v stale=%v", valid, stale)
			}
		})
	}
	different := original
	different.current = make([]byte, sha256.Size)
	if valid, stale := currentCertificate(different, start); valid || stale {
		t.Fatal("foreign DER digest treated as current or merely old")
	}
	different = original
	different.issued = false
	if valid, _ := currentCertificate(different, start); valid {
		t.Fatal("unissued or revoked association became current")
	}
	different = original
	projected := end.Add(time.Second)
	different.expiry = &projected
	if valid, _ := currentCertificate(different, start); valid {
		t.Fatal("mismatching SQL expiry accepted")
	}
}
