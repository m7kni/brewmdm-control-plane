package schema_test

import (
	"bytes"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestIdentityRenewalAuditMigration278(t *testing.T) {
	current := currentSchemaCached(t)
	index := slices.IndexFunc(current.Steps, func(step appschema.Step) bool { return step.ID == "278" })
	target := current
	if index >= 0 && index+1 < len(current.Steps) {
		target = fingerprinttest.SnapshotSource(t, current, index+1)
	}

	h := startEmptyParallel(t)
	ctx := t.Context()
	fingerprinttest.Apply(ctx, t, h, target)
	if !t.Run("fresh", func(t *testing.T) { verifyIdentityRenewalAudit(t, h) }) {
		return
	}
	if index < 1 || current.Steps[index-1].ID != "277" || current.Steps[index].ToDigest != target.HexDigest() {
		t.Fatal("missing identity renewal audit transition from 277 to 278")
	}
	prior := fingerprinttest.SnapshotSource(t, current, index)
	if prior.HexDigest() != "e8b16de1dc4f48db3e4fe5a4c7f4b111a9e2256cfc3e25bcedba4df3f3433f7d" {
		t.Fatal("wrong predecessor for identity renewal audit")
	}
	fresh := fingerprinttest.CatalogFingerprint(ctx, t, h)
	t.Run("upgrade277", func(t *testing.T) {
		ctx := t.Context()
		h.Reset(t)
		fingerprinttest.Apply(ctx, t, h, prior)
		f := newIdentityRenewalAuditFixture()
		legacy := recordRenewalAudit(t, h, renewalRequested, f.actor, nil, f.subject, f.browser)
		const readLegacy = `SELECT to_jsonb(a)::text FROM audit_events AS a WHERE id=$1`
		var before, after string
		if err := h.ApplicationPool().QueryRow(ctx, readLegacy, legacy).Scan(&before); err != nil {
			t.Fatal(err)
		}
		fingerprinttest.Apply(ctx, t, h, target)
		assertMigrationState(ctx, t, h, target, index+1)
		if !bytes.Equal(fresh, fingerprinttest.CatalogFingerprint(ctx, t, h)) {
			t.Fatal("fresh and upgraded catalogues differ")
		}
		if err := h.ApplicationPool().QueryRow(ctx, readLegacy, legacy).Scan(&after); err != nil || after != before {
			t.Fatalf("legacy browser audit row changed: %v", err)
		}
		verifyIdentityRenewalAudit(t, h)
	})
}

const (
	renewalRequested = "mdm.enrolment.identity-replacement-requested"
	renewalIssued    = "mdm.enrolment.acme-identity-issued"
	insertRenewal    = `INSERT INTO audit_events(id,event_type,actor_user_id,actor_device_id,subject_id,occurred_at,data)
VALUES($1,$2,$3,$4,$5,clock_timestamp(),$6::jsonb)`
)

type renewalAuditFields = map[string]any

type identityRenewalAuditFixture struct {
	actor, subject         uuid.UUID
	browser, agent, issued renewalAuditFields
}

func newIdentityRenewalAuditFixture() identityRenewalAuditFixture {
	actor, subject := uuid.New(), uuid.New()
	base := renewalAuditFields{
		"schemaVersion":  1,
		"enrolmentId":    subject.String(),
		"commandId":      "aaaaaaaa-0000-4000-8000-000000000001",
		"targetProtocol": "acme",
		"reason":         "protocol-migration",
	}
	browser, agent := maps.Clone(base), maps.Clone(base)
	browser["targetProtocol"] = "scep"
	browser["reason"] = "expiry"
	browser["sessionId"] = "aaaaaaaa-0000-4000-8000-000000000002"
	agent["agentCredentialId"] = "aaaaaaaa-0000-4000-8000-000000000003"
	agent["agentUseId"] = "aaaaaaaa-0000-4000-8000-000000000004"
	return identityRenewalAuditFixture{
		actor: actor, subject: subject, browser: browser, agent: agent,
		issued: renewalAuditFields{
			"schemaVersion": 1, "orderId": subject.String(), "certificateSha256": strings.Repeat("a", 64),
			"attestationFormat": "apple", "mode": "replacement",
		},
	}
}

func recordRenewalAudit(t *testing.T, h *testdb.Harness, event string, actor, device, subject any, fields renewalAuditFields) uuid.UUID {
	t.Helper()
	id := uuid.New()
	if _, err := h.ApplicationPool().Exec(t.Context(), insertRenewal, id, event, actor, device, subject, fields); err != nil {
		t.Fatalf("expected %s audit insert to succeed: %v", t.Name(), err)
	}
	return id
}

func verifyIdentityRenewalAudit(t *testing.T, h *testdb.Harness) {
	t.Helper()
	f := newIdentityRenewalAuditFixture()
	refuse := func(t *testing.T, label, event string, actor, subject any, fields renewalAuditFields) {
		t.Helper()
		_, err := h.ApplicationPool().Exec(t.Context(), insertRenewal, uuid.New(), event, actor, nil, subject, fields)
		requireReaderSetError(t, label, err, "23514", "audit_events_mdm_enrolment_acme_check", "")
	}
	// The shared actor check rejects devices before the event-specific check.
	refuseDeviceActor := func(t *testing.T, event string, actor any, fields renewalAuditFields) {
		t.Helper()
		_, err := h.ApplicationPool().Exec(t.Context(), insertRenewal, uuid.New(), event, actor, uuid.New(), f.subject, fields)
		requireReaderSetError(t, "device actor", err, "23514", "audit_events_check2", "")
	}
	change := func(fields renewalAuditFields, key string, value any) renewalAuditFields {
		changed := maps.Clone(fields)
		changed[key] = value
		return changed
	}

	for _, form := range []struct {
		name   string
		fields renewalAuditFields
		ids    []string
	}{
		{"browser", f.browser, []string{"sessionId"}},
		{"agent", f.agent, []string{"agentCredentialId", "agentUseId"}},
	} {
		t.Run(form.name, func(t *testing.T) {
			recordRenewalAudit(t, h, renewalRequested, f.actor, nil, f.subject, form.fields)
			refuse(t, "missing actor", renewalRequested, nil, f.subject, form.fields)
			refuseDeviceActor(t, renewalRequested, f.actor, form.fields)
			refuse(t, "missing subject", renewalRequested, f.actor, nil, form.fields)
			refuse(t, "different subject", renewalRequested, f.actor, uuid.New(), form.fields)
			reject := func(label string, fields renewalAuditFields) {
				t.Helper()
				refuse(t, label, renewalRequested, f.actor, f.subject, fields)
			}
			reject("extra field", change(form.fields, "unexpected", true))
			for _, key := range form.ids {
				missing := maps.Clone(form.fields)
				delete(missing, key)
				reject("missing "+key, missing)
				for _, invalid := range []struct {
					label string
					value any
				}{
					{"null", nil}, {"uppercase", "AAAAAAAA-0000-4000-8000-000000000001"},
					{"unhyphenated", "aaaaaaaa000040008000000000000001"}, {"zero", uuid.Nil.String()},
				} {
					reject(invalid.label+" "+key, change(form.fields, key, invalid.value))
				}
				if form.name == "agent" {
					reject("number "+key, change(form.fields, key, 1))
					reject("malformed "+key, change(form.fields, key, "not-a-uuid"))
				}
			}
		})
	}

	t.Run("request_refusals", func(t *testing.T) {
		reject := func(label string, fields renewalAuditFields) {
			t.Helper()
			refuse(t, label, renewalRequested, f.actor, f.subject, fields)
		}
		reject("mixed attribution", change(f.agent, "sessionId", f.browser["sessionId"]))
		reject("browser with one agent field", change(f.browser, "agentUseId", f.agent["agentUseId"]))
		reject("unknown target protocol", change(f.browser, "targetProtocol", "unknown"))
		reject("unknown reason", change(f.browser, "reason", "unknown"))
		reject("wrong schema version", change(f.browser, "schemaVersion", 2))
		reject("zero command", change(f.browser, "commandId", uuid.Nil.String()))
		reject("noncanonical command", change(f.browser, "commandId", "AAAAAAAA-0000-4000-8000-000000000001"))
	})

	t.Run("issued", func(t *testing.T) {
		recordRenewalAudit(t, h, renewalIssued, nil, nil, f.subject, f.issued)
		refuse(t, "user actor", renewalIssued, f.actor, f.subject, f.issued)
		refuseDeviceActor(t, renewalIssued, nil, f.issued)
		refuse(t, "missing subject", renewalIssued, nil, nil, f.issued)
		refuse(t, "different order", renewalIssued, nil, uuid.New(), f.issued)
		refuse(t, "unexpected attribution", renewalIssued, nil, f.subject, change(f.issued, "sessionId", f.browser["sessionId"]))
		refuse(t, "wrong mode", renewalIssued, nil, f.subject, change(f.issued, "mode", "unknown"))
		refuse(t, "invalid digest", renewalIssued, nil, f.subject, change(f.issued, "certificateSha256", "bad"))
	})
}
