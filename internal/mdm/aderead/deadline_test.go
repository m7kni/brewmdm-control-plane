package aderead

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adesync"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

type deadlineWire func(*http.Request) (*http.Response, error)

func (w deadlineWire) RoundTrip(r *http.Request) (*http.Response, error) { return w(r) }

func TestADEDeviceReadReturnsMigrationDeadline(t *testing.T) {
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	h := testdb.StartWithSchema(t, source)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	user, session, identity := uuid.New(), uuid.New(), uuid.New()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := h.ApplicationPool().Exec(ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id)
 INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, user)
	testdb.SeedStartupBoundIdentity(ctx, t, h.ApplicationPool(), identity, user)
	exec(`INSERT INTO sessions(id,user_id,scope,oidc_identity_id,token_digest,csrf_digest,fresh_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',$3,$4,$5,clock_timestamp(),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '1 hour')`, session, user, identity, bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32))
	var instance string
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT instance_id::text FROM brewmdm_instance_identity WHERE singleton`).Scan(&instance); err != nil {
		t.Fatal(err)
	}
	key := sha256.Sum256([]byte("synthetic deadline wrapping material"))
	keys, err := brewcrypto.NewStaticKeyCustody(brewcrypto.WrappingKey{Version: 1, Material: key[:]})
	if err != nil {
		t.Fatal(err)
	}
	manager, err := brewcrypto.NewInstanceDEKManager(instance, brewcrypto.NewEnvelopeStore(h.ApplicationPool()), keys, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err = manager.Prepare(ctx); err != nil {
		t.Fatal(err)
	}
	factory, err := brewcrypto.NewTxCipherFactory(instance, keys)
	if err != nil {
		t.Fatal(err)
	}
	preparation, err := ade.NewCredentialPreparation(h.ApplicationPool(), factory, instance)
	if err != nil {
		t.Fatal(err)
	}
	custody, err := ade.NewPreparedTokenCustody(h.ApplicationPool(), preparation)
	if err != nil {
		t.Fatal(err)
	}
	transport := deadlineWire(func(r *http.Request) (*http.Response, error) {
		var body string
		switch r.URL.Path {
		case "/session":
			body = `{"auth_session_token":"synthetic"}`
		case "/account":
			body = `{"server_uuid":"fixture-server","server_name":"fixture","admin_id":"fixture"}`
		default:
			t.Fatalf("unexpected request %s", r.URL.Path)
		}
		return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body))}, nil
	})
	token, err := json.Marshal(map[string]string{"consumer_key": "synthetic", "consumer_secret": "synthetic", "access_token": "synthetic", "access_secret": "synthetic", "access_token_expiry": time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano)})
	if err != nil {
		t.Fatal(err)
	}
	defer clear(token)
	if err = custody.Import(ctx, token, "", ade.ClientConfig{UserAgent: "offline deadline fixture", Transport: transport}); err != nil {
		t.Fatal(err)
	}
	coordinates, err := custody.Coordinates(ctx)
	if err != nil {
		t.Fatal(err)
	}
	store, err := adesync.NewPostgresStore(h.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	tx, err := store.BeginSync(ctx, adesync.Binding{ServerID: "fixture-server", CredentialVersion: coordinates.Version})
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Close(ctx)
	if err = tx.Reset(ctx); err != nil {
		t.Fatal(err)
	}
	deadline := time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC)
	now := time.Now().UTC()
	if err = tx.Apply(ctx, []ade.Device{{SerialNumber: "DEADLINE", MDMMigrationDeadline: &deadline}, {SerialNumber: "ABSENT"}}, now); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx, adesync.Cursor{Value: "fixture", ObservedAt: now}); err != nil {
		t.Fatal(err)
	}
	limits, err := adminapi.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	svc, err := NewService(h.ApplicationPool(), limits, 10000, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	actor := auth.Session{ID: session.String(), UserID: user.String(), Scope: authz.GeneralSession}
	page, err := svc.List(ctx, actor, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Devices) != 2 {
		t.Fatalf("got %d devices", len(page.Devices))
	}
	for _, serial := range []string{"DEADLINE", "ABSENT"} {
		detail, err := svc.Get(ctx, actor, RecordID(serial))
		if err != nil {
			t.Fatal(err)
		}
		if detail.Device == nil {
			t.Fatal("missing detail")
		}
		var listed *Device
		for i := range page.Devices {
			if page.Devices[i].Serial == serial {
				listed = &page.Devices[i]
			}
		}
		if listed == nil {
			t.Fatalf("missing list record %s", serial)
		}
		for _, d := range []Device{*listed, *detail.Device} {
			wire, err := json.Marshal(d)
			if err != nil {
				t.Fatal(err)
			}
			var fields map[string]json.RawMessage
			if err := json.Unmarshal(wire, &fields); err != nil {
				t.Fatal(err)
			}
			want := `null`
			if serial == "DEADLINE" {
				want = `"2027-01-02T03:04:05Z"`
			}
			if string(fields["migrationDeadline"]) != want {
				t.Errorf("%s migrationDeadline=%s want %s", serial, fields["migrationDeadline"], want)
			}
		}
	}
}
