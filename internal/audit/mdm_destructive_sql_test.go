package audit

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// A fresh install enforces the current v2 session kinds. Migration 076
// enforces its original v2 kinds without rewriting a historical v1 event.
func TestMDMDestructiveAuditSQLSessionKind(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	h := testdb.StartEmpty(t)
	directory := os.DirFS("../../db/schema")
	names, err := fs.Glob(directory, "*.sql")
	if err != nil {
		t.Fatal(err)
	}
	files := fstest.MapFS{}
	for _, name := range names {
		content, err := fs.ReadFile(directory, name)
		if err != nil {
			t.Fatal(err)
		}
		files[name] = &fstest.MapFile{Data: content}
	}
	for _, mode := range []string{"fresh", "forward"} {
		t.Run(mode, func(t *testing.T) {
			h.Reset(t)
			install := fstest.MapFS{}
			for name, file := range files {
				// Use the predecessor, not today's schema with one fragment omitted.
				if mode == "forward" && name >= "000000001045_" {
					continue
				}
				install[name] = file
			}
			source, err := appschema.Build(install)
			if err != nil {
				t.Fatal(err)
			}
			if err = appschema.Apply(ctx, h.MigrationPool(), source); err != nil {
				t.Fatal(err)
			}
			actor, subject := uuid.New(), uuid.New()
			seed := `WITH person AS (INSERT INTO users(id) VALUES($1) RETURNING id)
				INSERT INTO access_assignments(user_id,role,limited) SELECT id,'operator',false FROM person`
			if mode == "forward" {
				seed = `INSERT INTO users(id,role,state) VALUES($1,'operator','active')`
			}
			if _, err = h.ApplicationPool().Exec(ctx, seed, actor); err != nil {
				t.Fatal(err)
			}
			insert := func(data string) error {
				_, err := h.ApplicationPool().Exec(ctx, `INSERT INTO audit_events(event_type,actor_user_id,subject_id,occurred_at,data) VALUES('mdm.destructive-command.requested',$1,$2,clock_timestamp(),$3::jsonb)`, actor, subject, data)
				return err
			}
			legacy := `{"schemaVersion":1,"commandUuid":"` + uuid.NewString() + `","command":"EraseDevice","platform":"macOS","messageIncluded":false,"phoneNumberIncluded":false,"pinIncluded":false,"preserveDataPlan":false,"disallowProximitySetup":false,"obliterationBehavior":"DoNotObliterate","returnToService":"not-applicable","unlockTokenSource":"not-applicable"}`
			if mode == "forward" {
				if err = insert(legacy); err != nil {
					t.Fatal(err)
				}
				step, err := os.ReadFile("../../db/migrations/076_mdm_destructive_audit_session_kind.sql")
				if err != nil {
					t.Fatal(err)
				}
				if _, err = h.MigrationPool().Exec(ctx, string(step)); err != nil {
					t.Fatal(err)
				}
				var retained bool
				if err = h.ApplicationPool().QueryRow(ctx, `SELECT data=$1::jsonb FROM audit_events WHERE subject_id=$2`, legacy, subject).Scan(&retained); err != nil || !retained {
					t.Fatalf("historical event changed: %t %v", retained, err)
				}
			}
			valid := strings.Replace(legacy, `"schemaVersion":1`, `"schemaVersion":2,"sessionKind":"credential"`, 1)
			for _, kind := range []string{"credential", "oidc"} {
				if err = insert(strings.Replace(valid, `"credential"`, `"`+kind+`"`, 1)); err != nil {
					t.Errorf("%s refused: %v", kind, err)
				}
			}
			agent := strings.Replace(valid, `"credential"`, `"agent-credential"`, 1)
			err = insert(agent)
			if mode == "fresh" {
				if err != nil {
					t.Errorf("agent-credential refused on current schema: %v", err)
				}
			} else {
				var pgErr *pgconn.PgError
				if !errors.As(err, &pgErr) || pgErr.Code != "23514" {
					t.Errorf("agent-credential after migration 076: want CHECK violation, got %v", err)
				}
			}
			for name, bad := range map[string]string{
				"v1":             legacy,
				"missing kind":   strings.Replace(valid, `,"sessionKind":"credential"`, "", 1),
				"unknown kind":   strings.Replace(valid, `"credential"`, `"passkey"`, 1),
				"null kind":      strings.Replace(valid, `"credential"`, `null`, 1),
				"nonstring kind": strings.Replace(valid, `"credential"`, `true`, 1),
				"extra key":      strings.Replace(valid, `"schemaVersion":2`, `"schemaVersion":2,"provenance":"x"`, 1),
				"wrong version":  strings.Replace(valid, `"schemaVersion":2`, `"schemaVersion":3`, 1),
			} {
				var pgErr *pgconn.PgError
				if err = insert(bad); !errors.As(err, &pgErr) || pgErr.Code != "23514" {
					t.Errorf("%s: want CHECK violation, got %v", name, err)
				}
			}
		})
	}
}
