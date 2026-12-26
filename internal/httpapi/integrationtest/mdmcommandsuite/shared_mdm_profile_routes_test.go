package mdmcommandsuite

import (
	"bytes"
	"context"
	"crypto/sha256"
	"io/fs"
	"net/http"
	"os"
	"sync"
	"testing"
	"testing/fstest"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layercompose"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

type mdmProfileOpenAPIReadiness struct{}

func (mdmProfileOpenAPIReadiness) Ready(context.Context) error { return nil }

func productionMDMProfileRemovalRouter(t *testing.T, role string) (http.Handler, []byte, []byte, *testdb.Harness) {
	t.Helper()
	return profileRemovalRouter(t, role, false)
}

func profileRemovalRouter(t *testing.T, role string, layered bool) (http.Handler, []byte, []byte, *testdb.Harness) {
	t.Helper()
	harness := startMDMProfileRemovalHarness(t)
	ctx := context.Background()
	userID, sessionID := uuid.NewString(), uuid.NewString()
	token, csrf := bytes.Repeat([]byte{0x31}, 32), bytes.Repeat([]byte{0x32}, 32)
	tokenDigest := profileRemovalHTTPDigest("brewmdm.session-token/v1", token)
	csrfDigest := profileRemovalHTTPDigest("brewmdm.session-csrf/v1", csrf)
	if _, err := harness.ApplicationPool().Exec(ctx, `WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,$2,false FROM person`, userID, role); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO sessions (id, user_id, scope, token_digest, csrf_digest, fresh_at, last_seen_at, idle_expires_at, absolute_expires_at) VALUES ($1, $2, 'general', $3, $4, clock_timestamp(), clock_timestamp(), clock_timestamp()+interval '1 hour', clock_timestamp()+interval '1 hour')`, sessionID, userID, tokenDigest[:], csrfDigest[:]); err != nil {
		t.Fatal(err)
	}
	testdb.SignIn(ctx, t, harness.ApplicationPool(), sessionID)
	const enrolmentID = "33333333-3333-4333-8333-333333333333"
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_devices (device_channel_id, operating_system, os_version, platform, model_family) VALUES ('profile-removal-device', 'macOS', '26.0', 'macos', 'Mac')`); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolments (id, normalised_id, device_channel_id, enrolment_type, topic, push_magic, token_hex, enabled, token_update_tally) VALUES ($1, 'profile-removal-device', 'profile-removal-device', 'device', 'com.apple.mgmt.test', 'magic', 'aa', true, 1)`, enrolmentID); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_issued_access_rights (enrolment_id, rights_mask) VALUES ($1, 8191)`, enrolmentID); err != nil {
		t.Fatal(err)
	}
	validator, err := profiles.NewValidator(4096)
	if err != nil {
		t.Fatal(err)
	}
	service, err := profiles.NewService(profiles.NewPostgresStore(harness.ApplicationPool(), audit.NewPostgresAppender()), validator)
	if err != nil {
		t.Fatal(err)
	}
	if layered {
		service.SetLayerAdapter(layercompose.NewAuthoring(harness.ApplicationPool(), validator, nil))
	}
	router := chi.NewRouter()
	if err := httpapi.MountMDMProfileRoutes(router, httpapi.MDMProfileRoutesConfig{Sessions: auth.NewStore(harness.ApplicationPool()), Service: service, ExpectedOrigin: ownerEnrollmentTestOrigin, UploadBytes: 4096}); err != nil {
		t.Fatal(err)
	}
	return router, token, csrf, harness
}

var (
	mdmProfileRemovalSchemaOnce   sync.Once
	mdmProfileRemovalSchemaSource appschema.Source
	mdmProfileRemovalSchemaErr    error
)

// startMDMProfileRemovalHarness returns a harness holding the current schema,
// built with Build, on its own clone of the binary's template.
func startMDMProfileRemovalHarness(t *testing.T) *testdb.Harness {
	t.Helper()
	mdmProfileRemovalSchemaOnce.Do(func() {
		files := fstest.MapFS{}
		// Real routing now reads authentication-bound report provenance even when
		// capabilities are unavailable. Use the actual current schema, not a bounded
		// pre-generation fixture with synthetic columns standing in for migrations.
		root := os.DirFS("../../../../db/schema")
		names, err := fs.Glob(root, "*.sql")
		if err != nil {
			mdmProfileRemovalSchemaErr = err
			return
		}
		for _, name := range names {
			content, err := fs.ReadFile(root, name)
			if err != nil {
				mdmProfileRemovalSchemaErr = err
				return
			}
			files[name] = &fstest.MapFile{Data: content}
		}
		mdmProfileRemovalSchemaSource, mdmProfileRemovalSchemaErr = appschema.Build(files)
	})
	if mdmProfileRemovalSchemaErr != nil {
		t.Fatal(mdmProfileRemovalSchemaErr)
	}
	return testdb.StartWithSchema(t, mdmProfileRemovalSchemaSource)
}

func profileRemovalHTTPDigest(domain string, value []byte) [sha256.Size]byte {
	return sha256.Sum256(append(append([]byte(domain), 0), value...))
}
