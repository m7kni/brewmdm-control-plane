package auditexport

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// An Activation Lock request was stored but missing from the viewer. It must be
// selectable and exportable, and the export must still mask its credential
// references.
func TestStoredActivationLockRequestIsShownAndExportedMasked(t *testing.T) {
	ctx := t.Context()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	pool := testdb.StartWithSchema(t, source).ApplicationPool()
	actor, enrolment := uuid.New(), uuid.New()
	at := time.Now().UTC().Truncate(time.Microsecond)
	if _, err := pool.Exec(ctx, `WITH person AS (INSERT INTO users(id,state,created_at) VALUES ($1,'active',$2) RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, actor, at); err != nil {
		t.Fatal(err)
	}
	attempt := audit.MDMActivationLockAttempt{Code: uuid.New(), Confirmation: uuid.New(), Credential: uuid.New(), Agent: uuid.New(), Use: uuid.New()}
	entry, err := attempt.Entry(audit.MDMActivationLockServerCodeAdmitted, actor, enrolment, at)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	if err := audit.NewPostgresAppender().Append(ctx, tx, entry); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	service, err := NewService(pool)
	if err != nil {
		t.Fatal(err)
	}
	service.bound = func(ctx context.Context) (context.Context, context.CancelFunc) { return context.WithCancel(ctx) }

	name := string(audit.MDMActivationLockServerCodeAdmitted)
	page, err := service.Timeline(ctx, TimelineQuery{Category: "mdm"})
	if err != nil || len(page.Items) != 1 || page.Items[0].EventType != name {
		t.Fatalf("timeline does not show the stored %s event: %+v, %v", name, page.Items, err)
	}
	page, err = service.Timeline(ctx, TimelineQuery{Category: "mdm", EventNames: []string{name}})
	if err != nil || len(page.Items) != 1 {
		t.Fatalf("filter by %s = %+v, %v", name, page.Items, err)
	}
	artifact, err := service.Export(ctx, actor.String(), Scope{Category: "mdm", EventTypes: []string{name}, WindowToken: page.WindowToken}, JSON)
	if err != nil {
		t.Fatal(err)
	}
	var exported struct {
		Rows []struct {
			EventType string         `json:"eventType"`
			Data      map[string]any `json:"data"`
		} `json:"rows"`
	}
	if err := json.Unmarshal(artifact.Content, &exported); err != nil {
		t.Fatal(err)
	}
	if len(exported.Rows) != 1 || exported.Rows[0].EventType != name || exported.Rows[0].Data["serverCodeId"] != attempt.Code.String() {
		t.Fatalf("window export = %s", artifact.Content)
	}
	for key, hidden := range map[string]uuid.UUID{"adeCredentialVersion": attempt.Credential, "agentCredentialId": attempt.Agent} {
		if exported.Rows[0].Data[key] != "[redacted]" || strings.Contains(string(artifact.Content), hidden.String()) {
			t.Errorf("window export discloses %s", key)
		}
	}
}
