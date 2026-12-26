package mdmreadsuite

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/fstest"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/m7kni/brewmdm-protocol/go/browserauth"
)

type mountedSyncIdentity struct {
	session   auth.Session
	token     []byte
	csrf      []byte
	enrolment uuid.UUID
}

func TestMDMDeclarationSyncMountedRouteUsesDatabaseAuthorityMatrix(t *testing.T) {
	t.Parallel()
	harness := startMDMDeclarationSyncHarness(t)
	ctx := context.Background()
	store := auth.NewStore(harness.ApplicationPool())
	service := declarative.NewOperatorService(harness.ApplicationPool(), audit.NewPostgresAppender(), false)

	for index, candidate := range []struct {
		name       string
		role       string
		stale      bool
		disabled   bool
		unproved   bool
		wrongScope bool
		want       int
	}{
		{name: "owner", role: "owner", want: http.StatusAccepted},
		{name: "admin", role: "admin", want: http.StatusAccepted},
		{name: "operator", role: "operator", want: http.StatusAccepted},
		{name: "auditor", role: "auditor", want: http.StatusForbidden},
		{name: "unproved owner", role: "owner", unproved: true, want: http.StatusUnauthorized},
		// Declarative sync is routine (#1550): a day-old proof syncs
		// through the mounted route.
		{name: "owner a day after sign-in", role: "owner", stale: true, want: http.StatusAccepted},
		{name: "ended identity", role: "owner", disabled: true, want: http.StatusUnauthorized},
		{name: "wrong scope", role: "owner", wrongScope: true, want: http.StatusUnauthorized},
	} {
		candidate := candidate
		t.Run(candidate.name, func(t *testing.T) {
			identity := seedMountedSyncIdentity(ctx, t, harness, index, candidate)
			if err := declarative.NewPostgresEngine(harness.ApplicationPool(), false).Enable(ctx, identity.enrolment, identity.session.UserID); err != nil {
				t.Fatal(err)
			}
			before := mountedSyncEffectCounts(ctx, t, harness, identity.enrolment)
			router := chi.NewRouter()
			if err := httpapi.MountMDMDeclarationRoutes(router, httpapi.MDMDeclarationRoutesConfig{
				Sessions: store, Authority: service, Service: service, ExpectedOrigin: ownerEnrollmentTestOrigin,
			}); err != nil {
				t.Fatal(err)
			}
			request := mountedSyncRequest(identity)
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			if response.Code != candidate.want {
				t.Fatalf("mounted sync status=%d body=%s, want %d", response.Code, response.Body, candidate.want)
			}
			after := mountedSyncEffectCounts(ctx, t, harness, identity.enrolment)
			if candidate.want == http.StatusAccepted {
				if after.commands-before.commands != 1 || after.queue-before.queue != 1 || after.dispatch-before.dispatch != 1 || after.audits-before.audits != 1 || after.receipts-before.receipts != 1 {
					t.Fatalf("accepted mounted sync effect delta=%+v, want one command/queue/dispatch/audit/receipt", mountedSyncEffectDelta(before, after))
				}
			} else if before != after {
				t.Fatalf("refused mounted sync changed effects before=%+v after=%+v", before, after)
			}
		})
	}
}

type mountedSyncEffects struct {
	commands int
	queue    int
	dispatch int
	audits   int
	receipts int
}

func mountedSyncEffectCounts(ctx context.Context, t *testing.T, harness *testdb.Harness, enrolment uuid.UUID) mountedSyncEffects {
	t.Helper()
	var effects mountedSyncEffects
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT
		(SELECT count(*) FROM mdm_commands AS command JOIN mdm_enrolment_queue AS queue_entry ON queue_entry.command_id=command.id WHERE queue_entry.enrolment_id=$1),
		(SELECT count(*) FROM mdm_enrolment_queue WHERE enrolment_id=$1),
		(SELECT count(*) FROM mdm_push_dispatch WHERE enrolment_id=$1),
		(SELECT count(*) FROM audit_events WHERE event_type='mdm.declarative.sync-requested' AND subject_id=$1),
		(SELECT count(*) FROM mdm_declaration_operator_receipts WHERE operation='sync')`, enrolment).Scan(&effects.commands, &effects.queue, &effects.dispatch, &effects.audits, &effects.receipts); err != nil {
		t.Fatal(err)
	}
	return effects
}

func mountedSyncEffectDelta(before, after mountedSyncEffects) mountedSyncEffects {
	return mountedSyncEffects{
		commands: after.commands - before.commands,
		queue:    after.queue - before.queue,
		dispatch: after.dispatch - before.dispatch,
		audits:   after.audits - before.audits,
		receipts: after.receipts - before.receipts,
	}
}

func mountedSyncRequest(identity mountedSyncIdentity) *http.Request {
	request := httptest.NewRequest(http.MethodPost, "/api/v1/mdm/enrolments/"+identity.enrolment.String()+"/declarative-management/sync", strings.NewReader(`{}`))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Origin", ownerEnrollmentTestOrigin)
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Set("Sec-Fetch-Mode", "cors")
	request.Header.Set("Idempotency-Key", "mounted-sync-authority-key-"+identity.enrolment.String())
	csrf := base64.RawURLEncoding.EncodeToString(identity.csrf)
	request.Header.Set("X-CSRF-Token", csrf)
	request.AddCookie(&http.Cookie{Name: "__Host-brewmdm-session", Value: base64.RawURLEncoding.EncodeToString(identity.token), Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	request.AddCookie(&http.Cookie{Name: "__Host-brewmdm-csrf", Value: csrf, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	return request
}

// seedMountedSyncIdentity seeds a user, an enrolment and a session signed in
// through the provider. An unproved session names no identity, a disabled one
// names an identity that has ended, and wrongScope is a recovery session.
func seedMountedSyncIdentity(ctx context.Context, t *testing.T, harness *testdb.Harness, index int, candidate struct {
	name       string
	role       string
	stale      bool
	disabled   bool
	unproved   bool
	wrongScope bool
	want       int
}) mountedSyncIdentity {
	t.Helper()
	userID, sessionID, enrolmentID := uuid.New(), uuid.New(), uuid.New()
	channel := "mounted-sync-device-" + strconv.Itoa(index)
	tokenSeed := []byte{0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37}[index]
	csrfSeed := []byte{0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67}[index]
	token := bytes.Repeat([]byte{tokenSeed}, int(browserauth.BrowserAuthGeneralSessionTokenBytes))
	csrf := bytes.Repeat([]byte{csrfSeed}, int(browserauth.BrowserAuthGeneralSessionCsrfTokenBytes))
	tokenDigest := mountedSyncSecretDigest("brewmdm.session-token/v1", token)
	csrfDigest := mountedSyncSecretDigest("brewmdm.session-csrf/v1", csrf)
	if _, err := harness.ApplicationPool().Exec(ctx, `WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,$2,false FROM person`, userID, candidate.role); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_devices (device_channel_id, operating_system, os_version, platform, model_family) VALUES ($1, 'macOS', '26.0', 'macos', 'Mac')`, channel); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolments (id, normalised_id, device_channel_id, enrolment_type, topic, push_magic, token_hex, enabled, token_update_tally, supervised) VALUES ($1, $2, $2, 'device', 'com.example.mounted-sync', 'magic', 'aa', true, 1, true)`, enrolmentID, channel); err != nil {
		t.Fatal(err)
	}
	scope := "general"
	if candidate.wrongScope {
		scope = "recovery"
	}
	freshAt := "clock_timestamp()"
	if candidate.stale {
		freshAt = "clock_timestamp()-interval '1 day'"
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO sessions (id, user_id, scope, token_digest, csrf_digest, fresh_at, idle_expires_at, absolute_expires_at) VALUES ($1, $2, $3, $4, $5, `+freshAt+`, clock_timestamp()+interval '1 hour', clock_timestamp()+interval '1 hour')`, sessionID, userID, scope, tokenDigest[:], csrfDigest[:]); err != nil {
		t.Fatal(err)
	}
	if !candidate.unproved && !candidate.wrongScope {
		identity := testdb.SignIn(ctx, t, harness.ApplicationPool(), sessionID)
		if candidate.disabled {
			if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE oidc_identities SET state='disabled', disabled_at=clock_timestamp() WHERE id=$1`, identity); err != nil {
				t.Fatal(err)
			}
		}
	}
	return mountedSyncIdentity{session: auth.Session{ID: sessionID.String(), UserID: userID.String(), Scope: authz.SessionScope(scope)}, token: token, csrf: csrf, enrolment: enrolmentID}
}

func mountedSyncSecretDigest(domain string, value []byte) [sha256.Size]byte {
	return sha256.Sum256(append(append([]byte(domain), 0), value...))
}

// startMDMDeclarationSyncHarness returns a harness holding the current schema,
// built with BuildSQLOnly, on its own clone of the binary's template.
func startMDMDeclarationSyncHarness(t *testing.T) *testdb.Harness {
	t.Helper()
	return testdb.StartWithSchema(t, mdmDeclarationSyncSource(t))
}

var (
	mdmDeclarationSyncSchemaOnce   sync.Once
	mdmDeclarationSyncSchemaSource appschema.Source
	mdmDeclarationSyncSchemaErr    error
)

// mdmDeclarationSyncSource is the current schema built with BuildSQLOnly.
func mdmDeclarationSyncSource(t *testing.T) appschema.Source {
	t.Helper()
	mdmDeclarationSyncSchemaOnce.Do(func() {
		entries, err := os.ReadDir("../../../../db/schema")
		if err != nil {
			mdmDeclarationSyncSchemaErr = err
			return
		}
		files := fstest.MapFS{}
		for _, entry := range entries {
			if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".sql") {
				continue
			}
			contents, err := fs.ReadFile(os.DirFS("../../../../db/schema"), entry.Name())
			if err != nil {
				mdmDeclarationSyncSchemaErr = err
				return
			}
			files[entry.Name()] = &fstest.MapFile{Data: contents}
		}
		mdmDeclarationSyncSchemaSource, mdmDeclarationSyncSchemaErr = appschema.BuildSQLOnly(files)
	})
	if mdmDeclarationSyncSchemaErr != nil {
		t.Fatalf("build declaration sync schema: %v", mdmDeclarationSyncSchemaErr)
	}
	return mdmDeclarationSyncSchemaSource
}
