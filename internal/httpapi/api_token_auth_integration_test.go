package httpapi

import (
	"context"
	"crypto/sha256"
	"os"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

var (
	apiTokenSchemaOnce   sync.Once
	apiTokenSchemaSource appschema.Source
	apiTokenSchemaErr    error
)

// startAPITokenHarness returns a harness holding the complete current schema,
// built with Build, on its own clone of the binary's template.
func startAPITokenHarness(t *testing.T) *testdb.Harness {
	t.Helper()
	apiTokenSchemaOnce.Do(func() {
		// The complete catalogue: the apply gate column and its ledger live in a
		// later fragment that depends on the group and Brewfile tables.
		files := fstest.MapFS{}
		names, err := os.ReadDir("../../db/schema")
		if err != nil {
			apiTokenSchemaErr = err
			return
		}
		for _, entry := range names {
			name := entry.Name()
			if !strings.HasSuffix(name, ".sql") {
				continue
			}
			content, err := os.ReadFile("../../db/schema/" + name) // #nosec G304 -- committed schema fragment names.
			if err != nil {
				apiTokenSchemaErr = err
				return
			}
			files[name] = &fstest.MapFile{Data: content}
		}
		apiTokenSchemaSource, apiTokenSchemaErr = appschema.Build(files)
	})
	if apiTokenSchemaErr != nil {
		t.Fatal(apiTokenSchemaErr)
	}
	return testdb.StartWithSchema(t, apiTokenSchemaSource)
}

func seedAPITokenBrowserSession(ctx context.Context, t *testing.T, harness *testdb.Harness, role authz.Role) auth.Session {
	t.Helper()
	userID, sessionID := uuid.New(), uuid.New()
	if _, err := harness.ApplicationPool().Exec(ctx, `WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,$2,false FROM person`, userID, string(role)); err != nil {
		t.Fatal(err)
	}
	token, csrf := sha256.Sum256([]byte("api-token-session:"+sessionID.String())), sha256.Sum256([]byte("api-token-csrf:"+sessionID.String()))
	// Fresh-session authorization compares against PostgreSQL time and rejects
	// future proofs, so the fixture must not stamp authority from the host clock.
	var now time.Time
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',$3,$4,$5,$5,$6,$7)`, sessionID, userID, token[:], csrf[:], now, now.Add(time.Hour), now.Add(2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	testdb.SignIn(ctx, t, harness.ApplicationPool(), sessionID)
	return auth.Session{ID: sessionID.String(), UserID: userID.String(), Scope: authz.GeneralSession}
}
