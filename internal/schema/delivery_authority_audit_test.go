package schema_test

import (
	"maps"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestDeliveryAuthorityAudit(t *testing.T) {
	h := startEmptyParallel(t)
	fingerprinttest.Apply(t.Context(), t, h, currentSchemaCached(t))
	verifyDeliveryAudit(t, h, newPersistedReaderSetFixture(t, h))
}

func verifyDeliveryAudit(t *testing.T, h *testdb.Harness, f persistedReaderSetFixture) {
	t.Helper()
	ctx, app := t.Context(), h.ApplicationPool()
	var actor uuid.UUID
	if err := app.QueryRow(ctx, `SELECT enrollment_approving_owner_user_id FROM managed_endpoints WHERE id=$1`, f.deviceID).Scan(&actor); err != nil {
		t.Fatal(err)
	}
	type fields = map[string]any
	subject := uuid.New()
	const insert = `INSERT INTO audit_events(event_type,actor_user_id,actor_device_id,subject_id,occurred_at,data) VALUES($1,$2,$3,$4,clock_timestamp(),$5::jsonb)`
	probe := func(event string, user, device, target any, data fields) {
		t.Helper()
		if _, err := app.Exec(ctx, insert, event, user, device, target, data); err != nil {
			t.Fatalf("admit %s: %v", event, err)
		}
		refuse := func(label string, u, d, s any, b fields) {
			t.Helper()
			_, err := app.Exec(ctx, insert, event, u, d, s, b)
			requireReaderSetError(t, event+" "+label, err, "23514", "", "")
		}
		for key, v := range data {
			b := maps.Clone(data)
			delete(b, key)
			refuse("missing "+key, user, device, target, b)
			// A delivery with an explicit null revision is the valid clear envelope.
			if v != nil && (event != "mdm.app-configuration.delivery" || key != "revision") {
				b[key] = nil
				refuse("null "+key, user, device, target, b)
			}
			if strings.HasSuffix(key, "Id") || key == "authenticationGeneration" {
				b[key] = uuid.Nil.String()
				refuse("zero "+key, user, device, target, b)
			}
			b[key] = []string{"wrong type"}
			refuse("type "+key, user, device, target, b)
		}
		for _, key := range []string{"configuration", "digest", "diagnostic"} {
			b := maps.Clone(data)
			b[key] = "unexpected"
			refuse(key, user, device, target, b)
		}
		if user == nil {
			refuse("wrong actor", actor, device, target, data)
		} else {
			refuse("no actor", nil, device, target, data)
		}
		if target == nil {
			refuse("subject", user, device, subject, data)
		} else {
			refuse("missing subject", user, device, nil, data)
		}
		if data["sessionId"] != nil {
			b := maps.Clone(data)
			b["agentCredentialId"] = uuid.NewString()
			refuse("mixed attribution", user, device, target, b)
		}
		if data["outcome"] == "declarative-conflict" {
			b := maps.Clone(data)
			b["queueId"] = uuid.NewString()
			refuse("conflict queue", user, device, target, b)
		}
		if event == "mdm.app-configuration.saved" {
			for _, v := range []any{0, -1, 1.25, "1", uint64(1) << 63} {
				b := maps.Clone(data)
				b["revision"] = v
				refuse("revision", user, device, target, b)
			}
			for _, v := range []string{"bad", "test..example", "a." + strings.Repeat("b", 254)} {
				b := maps.Clone(data)
				b["bundleIdentifier"] = v
				refuse("bundle", user, device, target, b)
			}
		}
		if device != nil {
			refuse("missing device actor", user, nil, target, data)
			b := maps.Clone(data)
			b["deviceId"] = uuid.NewString()
			refuse("different endpoint", user, device, target, b)
		}
	}
	const bundle = "test.example.app"
	for _, agent := range []bool{false, true} {
		attribution := fields{"sessionId": uuid.NewString()}
		if agent {
			attribution = fields{"agentCredentialId": uuid.NewString(), "agentUseId": uuid.NewString()}
		}
		saved := fields{"schemaVersion": 1, "bundleIdentifier": bundle, "revision": 1}
		maps.Copy(saved, attribution)
		probe("mdm.app-configuration.saved", actor, nil, nil, saved)
		for _, action := range []string{"assigned", "withdrawn"} {
			for _, kind := range []string{"group", "enrolment"} {
				b := fields{"schemaVersion": 1, "bundleIdentifier": bundle, "targetKind": kind, "targetId": uuid.NewString()}
				maps.Copy(b, attribution)
				probe("mdm.app-configuration."+action, actor, nil, subject, b)
			}
		}
		delete(attribution, "agentUseId")
		for _, action := range []string{"confirmed", "withdrawn"} {
			b := fields{"schemaVersion": 1, "occurrenceId": uuid.NewString(), "approvalReceiptId": uuid.NewString(), "deviceId": f.deviceID.String()}
			maps.Copy(b, attribution)
			if action == "confirmed" {
				maps.Copy(b, fields{"enrolmentId": uuid.NewString(), "authenticationGeneration": uuid.NewString(), "assignmentId": uuid.NewString(), "assignmentGeneration": 1, "applyActionId": uuid.NewString()})
			} else {
				b["phase"] = "staged"
				if agent {
					b["phase"] = "active"
				}
			}
			probe("device.reader-pair."+action, actor, nil, subject, b)
		}
	}
	probe("device.reader-pair.activated", nil, f.deviceID, subject, fields{"schemaVersion": 1, "occurrenceId": uuid.NewString(), "approvalReceiptId": uuid.NewString(), "deviceId": f.deviceID.String(), "enrolmentId": uuid.NewString(), "authenticationGeneration": uuid.NewString(), "challengeId": uuid.NewString()})
	for _, revision := range []any{nil, 1} {
		for _, outcome := range []string{"queued", "acknowledged", "failed", "declarative-conflict"} {
			b := fields{"schemaVersion": 1, "bundleIdentifier": bundle, "authenticationGeneration": uuid.NewString(), "intentId": uuid.NewString(), "revision": revision, "outcome": outcome}
			if outcome != "declarative-conflict" {
				b["queueId"] = uuid.NewString()
			}
			probe("mdm.app-configuration.delivery", nil, nil, subject, b)
		}
	}
	for _, action := range []string{"set", "withdrawn"} {
		probe("mdm.third-party-patcher.rollout-assignment-"+action, actor, nil, subject, fields{"schemaVersion": 1, "assignmentId": subject.String(), "targetKind": "enrolment", "targetId": uuid.NewString(), "effect": "include", "publicationPolicy": "fixed", "sessionId": uuid.NewString()})
	}
	probe("mdm.application.delivery-requested", nil, nil, subject, fields{"schemaVersion": 1, "actorKind": "patcher-rollout", "deliveryId": uuid.NewString(), "purpose": "application", "route": "command", "bundleIdentifier": bundle, "expectedVersion": "160", "packageSha256": strings.Repeat("a", 64), "commandUuid": uuid.NewString()})
}
