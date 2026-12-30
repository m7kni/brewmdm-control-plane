package schema_test

import (
	"bytes"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"

	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
)

// Migration 301 drops the four checks that repeated every audit event name
// (#4552). An installation on release 297 takes 298 to 301 in one run.
func TestAuditEventSharedChecksMigration301(t *testing.T) {
	ctx := t.Context()
	h := startEmptyParallel(t)
	current := currentSchemaCached(t)
	release, _ := auditSchemaAt(t, current, "298")
	before, index := auditSchemaAt(t, current, "301")
	target := auditSchemaAfter(t, current, index)
	fingerprinttest.Apply(ctx, t, h, before)
	want := auditChecks(ctx, t, h)
	for _, name := range auditSharedChecks {
		delete(want, name)
	}
	fingerprinttest.Apply(ctx, t, h, target)
	single := fingerprinttest.CatalogFingerprint(ctx, t, h)
	if !maps.Equal(auditChecks(ctx, t, h), want) {
		t.Error("migration 301 changed more than the four shared checks")
	}
	h.Reset(t)

	fingerprinttest.Apply(ctx, t, h, release)
	releaseFingerprint, releaseChecks := fingerprinttest.CatalogFingerprint(ctx, t, h), auditChecks(ctx, t, h)
	writeAuditEventRows(ctx, t, h, auditEventRows(t))
	stored := storedAuditEvents(ctx, t, h)
	fingerprinttest.Apply(ctx, t, h, target)
	assertMigrationState(ctx, t, h, target, index+1)
	if storedAuditEvents(ctx, t, h) != stored {
		t.Error("the upgrade rewrote a stored audit row")
	}
	if !bytes.Equal(single, fingerprinttest.CatalogFingerprint(ctx, t, h)) {
		t.Error("one run and single steps give different catalogues")
	}

	// The image of the earlier release refuses this schema.
	if err := appschema.Apply(ctx, h.MigrationPool(), release); !errors.Is(err, appschema.ErrSchemaMismatch) {
		t.Errorf("start the earlier release = %v, want a schema mismatch", err)
	}

	// The way back is a forward migration. It restores each earlier check from
	// the release before, and keeps every audit row.
	undo := []string{"BEGIN"}
	for _, name := range auditFamilyChecks {
		undo = append(undo, "ALTER TABLE audit_events DROP CONSTRAINT "+name)
	}
	for _, name := range slices.Sorted(maps.Keys(releaseChecks)) {
		if want[name] != releaseChecks[name] {
			undo = append(undo, fmt.Sprintf("ALTER TABLE audit_events ADD CONSTRAINT %s CHECK (%s) NOT VALID", name, releaseChecks[name]))
		}
	}
	undo = append(undo, "ALTER TABLE audit_events DROP CONSTRAINT audit_events_event_type_fkey", "DROP TABLE audit_event_types")
	// Migration 300 is not part of this change. Without its table the whole
	// catalogue can be compared with the release before 298.
	undo = append(undo, "DROP TABLE advisory_source_answers", "COMMIT")
	mustExec(ctx, t, h.MigrationPool(), strings.Join(undo, ";\n"))
	if !bytes.Equal(releaseFingerprint, fingerprinttest.CatalogFingerprint(ctx, t, h)) || storedAuditEvents(ctx, t, h) != stored {
		t.Error("the undo does not give back the earlier schema and the same rows")
	}
}

// One row in audit_event_types admits a name. No check on audit_events may hold
// a closed list of names, and every name needs a rule of its own.
func TestAuditEventNamesNeedOneRowAndTheirOwnRule(t *testing.T) {
	ctx := t.Context()
	h := startEmptyParallel(t)
	fingerprinttest.Apply(ctx, t, h, currentSchemaCached(t))
	checks := auditChecks(ctx, t, h)

	const insert = `INSERT INTO audit_events(event_type,occurred_at,data) VALUES('example.thing.changed',now(),'{"example":1}')`
	_, err := h.ApplicationPool().Exec(ctx, insert)
	requireReaderSetError(t, "write an unlisted event", err, "23503", "audit_events_event_type_fkey", "")
	mustExec(ctx, t, h.MigrationPool(), `INSERT INTO audit_event_types(event_type) VALUES('example.thing.changed')`)
	mustExec(ctx, t, h.ApplicationPool(), insert)
	if !maps.Equal(checks, auditChecks(ctx, t, h)) {
		t.Error("the new name changed a check on audit_events")
	}

	installAuditVerdict(ctx, t, h, "audit_verdict", checks)
	fixtures := auditEventRows(t)
	for _, tc := range []struct{ name, patch, rule string }{
		{"mdm.correlation.resolved", `{"extra":1}`, "mdm_profile"},
		{"mdm.layer.composer-paused", `{"extra":1}`, "mdm_profile"},
		{"mdm.layer.composer-resumed", `{"extra":1}`, "mdm_profile"},
		{"mdm.layer.targeting-carried", `{"extra":1}`, "mdm_profile"},
		{"mdm.layer.unit-rejected", `{"extra":1}`, "mdm_profile"},
		{"mdm.profile.layer-composed", `{"causes":[null]}`, "mdm_profile"},
		{"mdm.self-service.requested", `{"source":null}`, "mdm_self_service"},
		{"mdm.self-service.offer-set", `{"approval":null}`, "mdm_self_service"},
		{"mdm.self-service.offer-set", `{"versionPolicy":null}`, "mdm_self_service"},
		{"oidc.emergency.denied", `{"outcome":null}`, "oidc_emergency"},
		{"oidc.binding.replaced", `{"change":null}`, "oidc_emergency"},
		{"oidc.emergency.signed-in", "", "oidc_emergency"},
		{"oidc.admission.changed", "", "oidc_admission"},
		{"settings.runtime.changed", `{"before":"other"}`, "runtime_setting"},
		{"settings.runtime.changed", `{"after":"other"}`, "runtime_setting"},
		{"user.preassigned", `{"role":"other"}`, "user_preassigned"},
		{"user.preassigned", `{"role":"owner"}`, "user_preassigned"},
		{"user.preassigned", `{"customRoleId":null}`, "user_preassigned"},
	} {
		row := fixtures[tc.name][0]
		if tc.patch == `{"customRoleId":null}` {
			row.Data = []byte(`{"customRoleId":"00000009-0000-4000-8000-000000000009"}`)
		}
		patch := tc.patch
		if patch == "" {
			row.Subject = row.Actor
			patch = `{}`
		}
		const verdict = `SELECT unnest(audit_verdict($1,$2,$3,$4,$5::jsonb || $6::jsonb))`
		if got := queryAuditStrings(ctx, t, h, verdict, tc.name, row.Actor, row.Device, row.Subject, row.Data, `{}`); len(got) != 0 {
			t.Errorf("%s original refused: %v", tc.name, got)
		}
		if tc.patch == "" {
			row.Subject = nil
		}
		if got := queryAuditStrings(ctx, t, h, verdict, tc.name, row.Actor, row.Device, row.Subject, row.Data, patch); !slices.Contains(got, "audit_events_"+tc.rule+"_check") {
			t.Errorf("%s changed row: expected family refusal, got %v", tc.name, got)
		}
	}
	const probes = ` FROM (VALUES(NULL::uuid),('00000001-0000-4000-8000-000000000001')) AS actor(id),
 (VALUES(NULL::uuid),('00000001-0000-4000-8000-000000000001')) AS device(id),
 (VALUES(NULL::uuid),('00000001-0000-4000-8000-000000000001')) AS subject(id),
 (VALUES('{}'::jsonb),('[]'),('null'),('{"unexpected":1}')) AS payload(data)`
	if closed := queryAuditStrings(ctx, t, h, `SELECT DISTINCT unnest(audit_verdict('example.thing.changed',actor.id,device.id,subject.id,payload.data))`+probes); len(closed) != 0 {
		t.Errorf("these checks refuse a name that they do not own, so a new event would have to change them: %v", closed)
	}
	unruled := queryAuditStrings(ctx, t, h, `SELECT event_type FROM audit_event_types AS name
 WHERE NOT EXISTS (SELECT`+probes+` WHERE audit_verdict(name.event_type,actor.id,device.id,subject.id,payload.data)<>'{}')`)
	if !slices.Equal(unruled, []string{"example.thing.changed"}) {
		t.Errorf("events with no check for the actor, subject or data = %v, want only the synthetic one", unruled)
	}
}
