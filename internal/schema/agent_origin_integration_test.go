package schema_test

import (
	"bytes"
	"slices"
	"sync"
	"testing"

	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
)

// Use the immutable transition and its verified predecessor snapshot, not
// whichever fragment prefix or schema digest happens to be current.
func agentOriginAndNoticesStep(t *testing.T, current appschema.Source) int {
	t.Helper()
	const id = "194"
	index := slices.IndexFunc(current.Steps, func(step appschema.Step) bool { return step.ID == id })
	if index < 1 || current.Steps[index-1].ID != "193" || current.Steps[index].FromDigest != current.Steps[index-1].ToDigest {
		t.Fatalf("migration %s must start exactly at the step 193 target", id)
	}
	return index
}

func TestBindAgentOriginKeepsItsFirstBindingAndIsMigrationOwned(t *testing.T) {
	harness := startEmptyParallel(t)
	ctx := t.Context()
	source, err := currentSchemaSource()
	if err != nil {
		t.Fatal(err)
	}
	if err := appschema.Apply(ctx, harness.MigrationPool(), source); err != nil {
		t.Fatal(err)
	}
	const public, agent = "https://control.example.test", "https://devices.example.test"
	if err := appschema.BindPublicOrigin(ctx, harness.MigrationPool(), public); err != nil {
		t.Fatal(err)
	}
	for _, configured := range []string{agent, agent, "https://changed.example.test", public} {
		bound, err := appschema.BindAgentOrigin(ctx, harness.MigrationPool(), configured)
		if err != nil || bound != agent {
			t.Fatalf("BindAgentOrigin(%q) = %q, %v; want the first binding %q", configured, bound, err, agent)
		}
	}
	var persistedPublic, persistedAgent string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT public_origin, agent_origin FROM brewmdm_instance_identity WHERE singleton`).Scan(&persistedPublic, &persistedAgent); err != nil {
		t.Fatal(err)
	}
	if persistedPublic != public || persistedAgent != agent {
		t.Fatalf("persisted public=%q agent=%q, want independent bindings", persistedPublic, persistedAgent)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE brewmdm_instance_identity SET agent_origin='https://attacker.example.test' WHERE singleton`); err == nil {
		t.Fatal("application role changed the agent origin")
	}
	if _, err := harness.MigrationPool().Exec(ctx, `UPDATE brewmdm_instance_identity SET agent_origin='' WHERE singleton`); err == nil {
		t.Fatal("schema accepted an empty agent origin")
	}
	if _, err := appschema.BindAgentOrigin(ctx, harness.MigrationPool(), ""); err == nil {
		t.Fatal("bound an empty agent origin")
	}
}

func TestConcurrentAgentOriginBindHasOneWinner(t *testing.T) {
	harness := startEmptyParallel(t)
	ctx := t.Context()
	source, err := currentSchemaSource()
	if err != nil {
		t.Fatal(err)
	}
	if err := appschema.Apply(ctx, harness.MigrationPool(), source); err != nil {
		t.Fatal(err)
	}
	configured := []string{"https://first.example.test", "https://second.example.test"}
	bound := make([]string, len(configured))
	validated := make([]string, len(configured))
	errs := make([]error, len(configured))
	var workers sync.WaitGroup
	for index, origin := range configured {
		workers.Go(func() {
			bound[index], errs[index] = appschema.BindAgentOriginAfterValidation(ctx, harness.MigrationPool(), origin, func(candidate string) error {
				validated[index] = candidate
				return nil
			})
		})
	}
	workers.Wait()
	var persisted string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT agent_origin FROM brewmdm_instance_identity WHERE singleton`).Scan(&persisted); err != nil {
		t.Fatal(err)
	}
	for index := range configured {
		if errs[index] != nil || bound[index] != persisted || validated[index] != persisted {
			t.Errorf("bind %q = %q, validated %q, error %v; want the persisted winner %q", configured[index], bound[index], validated[index], errs[index], persisted)
		}
	}
}

// An upgrade equals a fresh install, and it binds nothing: an instance already in
// service keeps its public origin and starts with no agent origin.
func TestAgentOriginMigrationLeavesAnExistingInstanceUnbound(t *testing.T) {
	h := startEmptyParallel(t)
	current := currentSchemaCached(t)
	index := agentOriginAndNoticesStep(t, current)
	ctx := t.Context()
	predecessor := fingerprinttest.SnapshotSource(t, current, index)
	target := current
	if index+1 < len(current.Steps) {
		target = fingerprinttest.SnapshotSource(t, current, index+1)
	}
	fingerprinttest.Apply(ctx, t, h, target)
	fresh := fingerprinttest.CatalogFingerprint(ctx, t, h)
	h.Reset(t)
	fingerprinttest.Apply(ctx, t, h, predecessor)
	const public = "https://control.example.test"
	if err := appschema.BindPublicOrigin(ctx, h.MigrationPool(), public); err != nil {
		t.Fatal(err)
	}
	fingerprinttest.Apply(ctx, t, h, target)
	if upgraded := fingerprinttest.CatalogFingerprint(ctx, t, h); !bytes.Equal(upgraded, fresh) {
		t.Fatal("upgraded catalog differs from a fresh schema")
	}
	var persisted string
	var agent *string
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT public_origin, agent_origin FROM brewmdm_instance_identity WHERE singleton`).Scan(&persisted, &agent); err != nil {
		t.Fatal(err)
	}
	if persisted != public || agent != nil {
		t.Fatalf("upgraded instance public=%q agent=%v, want the public origin kept and no agent origin", persisted, agent)
	}
	for _, table := range []string{"device_messages", "device_message_recipients", "device_message_receipts"} {
		var allowed bool
		if err := h.ApplicationPool().QueryRow(ctx, `SELECT has_any_column_privilege(current_user,$1::text,'SELECT,INSERT,UPDATE,REFERENCES') OR has_table_privilege(current_user,$1::text,'DELETE,TRUNCATE,TRIGGER')`, table).Scan(&allowed); err != nil || allowed {
			t.Fatalf("application access to %s = %t, %v; want none", table, allowed, err)
		}
	}
}
