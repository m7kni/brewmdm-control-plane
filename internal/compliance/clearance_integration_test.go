package compliance

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
)

func TestBreachClearanceReviewRevision(t *testing.T) {
	t.Parallel()
	h := startComplianceSchema(t)
	ctx := t.Context()
	pool := h.ApplicationPool()
	owner := seedComplianceOwner(ctx, t, h, "owner", "general", "active", "live")
	admin := seedComplianceOwner(ctx, t, h, "admin", "general", "active", "live")
	auditor := seedComplianceOwner(ctx, t, h, "auditor", "general", "active", "live")
	service := NewService(pool, audit.NewPostgresAppender())
	clearance, ok := any(service).(interface {
		ClearBreach(context.Context, auth.Session, string, string, string) error
	})
	if !ok {
		t.Fatal("Homebrew compliance cannot clear a reviewed breach")
	}

	for _, tc := range []struct {
		name   string
		clean  bool
		status string
		actor  auth.Session
	}{
		{"with clean report", true, "compliant", owner},
		{"without clean report", false, "not-evaluated", admin},
	} {
		t.Run(tc.name, func(t *testing.T) {
			device := seedComplianceDevice(ctx, t, h, owner.UserID)
			older := seedComplianceReport(ctx, t, h, device, "containment-breach")
			reviewed := seedComplianceReport(ctx, t, h, device, "containment-unknown")
			latest := reviewed
			if tc.clean {
				latest = seedComplianceReport(ctx, t, h, device, "executed-contained")
			}
			_, err := pool.Exec(ctx, `
				INSERT INTO device_homebrew_compliance_state(
					device_id, status, first_violation_at, last_violation_at, latest_execution_id, latest_outcome, updated_at
				)
				SELECT $1, 'non-compliant', older.accepted_at, reviewed.accepted_at, latest.execution_id, latest.outcome, latest.accepted_at
				FROM homebrew_containment_reports older
				JOIN homebrew_containment_reports reviewed USING (device_id)
				JOIN homebrew_containment_reports latest USING (device_id)
				WHERE older.device_id=$1 AND older.execution_id=$2 AND reviewed.execution_id=$3 AND latest.execution_id=$4`,
				device, older, reviewed, latest)
			if err != nil {
				t.Fatal(err)
			}

			const reason = "Package inventory reviewed by the operator"
			if err := clearance.ClearBreach(ctx, auditor, device, reviewed, reason); !errors.Is(err, ErrForbidden) {
				t.Fatalf("auditor received %v", err)
			}
			if err := clearance.ClearBreach(ctx, tc.actor, device, reviewed, "  "); !errors.Is(err, ErrInvalidInput) {
				t.Fatalf("invalid reason received %v", err)
			}
			if err := clearance.ClearBreach(ctx, tc.actor, device, older, reason); !errors.Is(err, ErrConflict) {
				t.Fatalf("outdated review received %v", err)
			}
			if err := clearance.ClearBreach(ctx, tc.actor, device, reviewed, reason); err != nil {
				t.Fatal(err)
			}
			got, err := service.Read(ctx, tc.actor, device)
			if err != nil || got.Status != tc.status || got.LatestViolation != nil || got.LastViolationAt != nil {
				t.Fatalf("clearance did not produce %s: %v, status %s", tc.status, err, got.Status)
			}
			var savedActor, savedReason, savedExecution string
			if err := pool.QueryRow(ctx, `
				SELECT actor_user_id::text, reason, execution_id::text FROM homebrew_containment_clearances WHERE device_id=$1`, device).
				Scan(&savedActor, &savedReason, &savedExecution); err != nil || savedActor != tc.actor.UserID || savedReason != reason || savedExecution != reviewed {
				t.Fatalf("clearance attribution was not retained: %v", err)
			}
			var recorded int
			if err := pool.QueryRow(ctx, `
				SELECT count(*) FROM audit_events
				WHERE subject_id=$1 AND actor_user_id=$2 AND event_type='homebrew.containment-cleared'
				AND data->>'executionId'=$3 AND data->>'status'=$4`, device, tc.actor.UserID, reviewed, tc.status).
				Scan(&recorded); err != nil || recorded != 1 {
				t.Fatalf("expected one clearance audit event: count=%d, %v", recorded, err)
			}
		})
	}
}

func TestBreachReviewAndReportsUseSamePostClearanceState(t *testing.T) {
	t.Parallel()
	h := startComplianceSchema(t)
	ctx := t.Context()
	pool := h.ApplicationPool()
	owner := seedComplianceOwner(ctx, t, h, "owner", "general", "active", "live")
	authority := seedComplianceAuthority(ctx, t, h)
	service := NewService(pool, audit.NewPostgresAppender())
	device := authority.deviceID
	token := endpoint.SessionTokenDigest(authority.tokenDigest)
	breach := uuid.NewString()
	initial := containmentReport(t, breach, "containment-breach", nil)
	if _, err := service.Accept(ctx, token, initial); err != nil {
		t.Fatal(err)
	}
	smartGroups := groups.NewService(pool, groups.Limits{
		PageItems: 10, CursorUTF8Bytes: 100, ResponseBytes: 65536, NameUTF8Bytes: 128,
		DescriptionUTF8Bytes: 1024, MaximumTargets: 10,
	})
	group, err := smartGroups.Create(ctx, groups.CreateInput{
		UserID: owner.UserID, SessionID: owner.ID, Name: "Breach response", EndpointIDs: []string{device},
		IdempotencyDigest: bytes.Repeat([]byte{1}, sha256.Size), RequestFingerprint: bytes.Repeat([]byte{2}, sha256.Size),
	})
	if err != nil {
		t.Fatal(err)
	}
	rule := groups.Rule{Predicate: &groups.Predicate{Fact: "policy_conformance", Op: "equals", Value: "non-compliant"}}
	if err := smartGroups.SetRule(ctx, groups.SetRuleInput{UserID: owner.UserID, SessionID: owner.ID, GroupID: group.Group.ID, Rule: rule}); err != nil {
		t.Fatal(err)
	}
	review, err := service.ReviewBreach(ctx, owner, device, smartGroups)
	if err != nil {
		t.Fatal(err)
	}
	if review.ExecutionID != breach || review.StatusAfterClearance != "not-evaluated" ||
		len(review.Changes) != 1 || review.Changes[0].Presence != "unknown" ||
		len(review.SmartGroupChanges) != 1 || review.SmartGroupChanges[0].GroupID != group.Group.ID ||
		review.SmartGroupChanges[0].Change != "leave" {
		t.Fatalf("unexpected review shape: package changes=%d, group changes=%d, status=%s",
			len(review.Changes), len(review.SmartGroupChanges), review.StatusAfterClearance)
	}
	// A later inventory identifies the packages still installed from this run.
	inventoryID := uuid.NewString()
	if _, err := pool.Exec(ctx, `
		WITH data AS (SELECT clock_timestamp() AS now),
		    descriptor AS (
		        INSERT INTO homebrew_inventory_evidence_descriptors(device_id,evidence_digest,codec,raw_byte_length,created_at)
		        SELECT $1::uuid,'\x01','gzip',1,now FROM data RETURNING device_id,evidence_digest
		    ), observation AS (
		        INSERT INTO homebrew_inventory_observations(device_id,observation_id,collected_at,accepted_at,last_seen_collected_at,
		            last_seen_accepted_at,agent_version,homebrew_version,content_hash,evidence_digest,became_current,projection_outcome)
		        SELECT descriptor.device_id,$2::uuid,data.now,data.now,data.now,data.now,'test','test','test',descriptor.evidence_digest,true,'baseline'
		        FROM descriptor CROSS JOIN data RETURNING *
		    ), head AS (
		        INSERT INTO device_homebrew_inventory_heads(device_id,observation_id,history_observation_id,collected_at,accepted_at,content_hash,catalogue_metadata)
		        SELECT device_id,observation_id,observation_id,collected_at,accepted_at,content_hash,'[]' FROM observation
		    )
		INSERT INTO device_homebrew_inventory_current_packages(device_id,kind,tap_key,token,observation_id,first_observed_at,facts)
		SELECT device_id,'formula','homebrew/core','openssl@3',observation_id,collected_at,'{}' FROM observation`, device, inventoryID); err != nil {
		t.Fatal(err)
	}
	review, err = service.ReviewBreach(ctx, owner, device, smartGroups)
	if err != nil || review.InventoryCollectedAt == nil || len(review.Changes) != 1 || review.Changes[0].Presence != "installed" {
		t.Fatalf("review did not identify the installed package: %v", err)
	}

	if err := NewService(pool, rejectedComplianceAuditAppender{}).ClearBreach(ctx, owner, device, breach, "Review completed"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("audit failure did not refuse clearance: %v", err)
	}
	if err := service.ClearBreach(ctx, owner, device, breach, "Review completed"); err != nil {
		t.Fatalf("clearance did not succeed after audit rollback: %v", err)
	}
	preview, err := smartGroups.Preview(ctx, groups.PreviewInput{UserID: owner.UserID, SessionID: owner.ID, Rule: rule})
	if err != nil || len(preview.EndpointIDs) != 0 || preview.Counts.Unknown != 1 {
		t.Fatalf("smart-group evaluation disagrees with the clearance: %v, %+v", err, preview.Counts)
	}
	replayed, err := service.Accept(ctx, token, initial)
	if err != nil || replayed.Status() != "replayed" || replayed.Receipt().ComplianceStatus() != "non-compliant" {
		t.Fatalf("original receipt was rewritten: %v", err)
	}

	for _, report := range []struct{ outcome, status string }{
		{"target-denied", "not-evaluated"},
		{"executed-contained", "compliant"},
		{"containment-unknown", "non-compliant"},
		{"containment-breach", "non-compliant"},
	} {
		executionID := uuid.NewString()
		if _, err := service.Accept(ctx, token, containmentReport(t, executionID, report.outcome, nil)); err != nil {
			t.Fatalf("accept %s: %v", report.outcome, err)
		}
		projected, err := service.Read(ctx, owner, device)
		if err != nil || projected.Status != report.status {
			t.Fatalf("accept %s produced %s, expected %s: %v", report.outcome, projected.Status, report.status, err)
		}
		if report.status == "non-compliant" && (projected.LatestViolation == nil || projected.LatestViolation.ExecutionID != executionID) {
			t.Fatalf("accept %s did not activate the new breach", report.outcome)
		}
	}
}

func TestBreachReviewSurvivesUnavailableDirectory(t *testing.T) {
	t.Parallel()
	h := startComplianceSchema(t)
	ctx, pool := t.Context(), h.ApplicationPool()
	owner := seedComplianceOwner(ctx, t, h, "owner", "general", "active", "live")
	auditor := seedComplianceOwner(ctx, t, h, "auditor", "general", "active", "live")
	authority := seedComplianceAuthority(ctx, t, h)
	service := NewService(pool, audit.NewPostgresAppender())
	token := endpoint.SessionTokenDigest(authority.tokenDigest)
	device, breach := authority.deviceID, uuid.NewString()
	if _, err := service.Accept(ctx, token, containmentReport(t, breach, "containment-breach", nil)); err != nil {
		t.Fatal(err)
	}
	smart := groups.NewService(pool, groups.Limits{
		PageItems: 10, CursorUTF8Bytes: 100, ResponseBytes: 65536, NameUTF8Bytes: 128,
		DescriptionUTF8Bytes: 1024, MaximumTargets: 10,
	})
	save := func(name string, rule groups.Rule) string {
		t.Helper()
		digest := sha256.Sum256([]byte(name))
		g, err := smart.Create(ctx, groups.CreateInput{UserID: owner.UserID, SessionID: owner.ID, Name: name, EndpointIDs: []string{device},
			IdempotencyDigest: digest[:], RequestFingerprint: digest[:]})
		if err != nil {
			t.Fatal(err)
		}
		if err := smart.SetRule(ctx, groups.SetRuleInput{UserID: owner.UserID, SessionID: owner.ID, GroupID: g.Group.ID, Rule: rule}); err != nil {
			t.Fatal(err)
		}
		return g.Group.ID
	}
	policy := groups.Rule{Predicate: &groups.Predicate{Fact: "policy_conformance", Op: "equals", Value: "non-compliant"}}
	directory := groups.Rule{Predicate: &groups.Predicate{Fact: "external_group", Op: "present", Value: uuid.NewString()}}
	mixed := save("Mixed", groups.Rule{Any: []groups.Rule{policy, directory}})
	save("Dependent", groups.Rule{Predicate: &groups.Predicate{Fact: "device_group", Op: "present", Value: mixed}})
	save("Independent", policy)
	save("Unrelated", directory)
	provider := uuid.New()
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO external_device_metadata_provider_configurations
	    (id,provider_kind,tenant_id,client_id,secret_reference,secret_version,enabled,revision,created_at,updated_at)
	    VALUES ($1,'microsoft_intune_graph',$2,$3,$4,1,true,1,now()-interval '4 days',now())`, provider, uuid.New(), uuid.New(), "secret://external-device-metadata/"+provider.String())
	syncDirectory := func(age time.Duration) {
		t.Helper()
		run, snapshot := uuid.New(), uuid.New()
		at := time.Now().UTC().Add(-age)
		digest := sha256.Sum256(run[:])
		tx, err := pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		if _, err = tx.Exec(ctx, `SET CONSTRAINTS ALL DEFERRED`); err != nil {
			t.Fatal(err)
		}
		if _, err = tx.Exec(ctx, `INSERT INTO external_device_metadata_sync_runs
		    (id,provider_configuration_id,started_at,finished_at,outcome,snapshot_id,source_digest)
		    VALUES ($1,$2,$3,$3,'succeeded',$4,$5)`, run, provider, at, snapshot, digest[:]); err != nil {
			t.Fatal(err)
		}
		if _, err = tx.Exec(ctx, `INSERT INTO external_device_metadata_snapshots
		    (id,provider_configuration_id,sync_run_id,retrieved_at,published_at,source_digest,record_count)
		    VALUES ($1,$2,$3,$4,$4,$5,0)`, snapshot, provider, run, at, digest[:]); err != nil {
			t.Fatal(err)
		}
		if _, err = tx.Exec(ctx, `UPDATE external_device_metadata_provider_configurations SET current_snapshot_id=$2 WHERE id=$1`, provider, snapshot); err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
	check := func(stage, want string) {
		t.Helper()
		review, err := service.ReviewBreach(ctx, owner, device, smart)
		if err != nil || review.ExecutionID != breach || review.StatusAfterClearance != "not-evaluated" || len(review.Changes) != 1 {
			t.Fatalf("%s directory blocked breach review: %v", stage, err)
		}
		seen := map[string]string{}
		for _, change := range review.SmartGroupChanges {
			seen[change.GroupName] = change.Change
		}
		if len(review.SmartGroupChanges) != 3 || seen["Independent"] != "leave" || seen["Mixed"] != want || seen["Dependent"] != want {
			t.Fatalf("%s directory changes: %v", stage, seen)
		}
	}
	// An actual database failure reading the directory is different from
	// a successful read that finds no current snapshot.
	t.Run("directory query fails", func(t *testing.T) {
		lock, err := h.MigrationPool().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = lock.Rollback(ctx) }()
		if _, err := lock.Exec(ctx, "LOCK TABLE external_device_metadata_provider_configurations IN ACCESS EXCLUSIVE MODE"); err != nil {
			t.Fatal(err)
		}
		read, err := pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = read.Rollback(ctx) }()
		if _, err := read.Exec(ctx, "SET LOCAL lock_timeout = '100ms'"); err != nil {
			t.Fatal(err)
		}
		changes, err := smart.PreviewHomebrewConformance(ctx, read, owner, uuid.MustParse(device), "not-evaluated", time.Now())
		if !errors.Is(err, groups.ErrUnavailable) || changes != nil {
			t.Fatalf("failed directory query returned %v and %v", changes, err)
		}
	})
	syncDirectory(73 * time.Hour)
	check("stale", "unavailable")
	syncDirectory(time.Hour)
	check("recovered", "leave")
	exec(`UPDATE external_device_metadata_provider_configurations SET enabled=false WHERE id=$1`, provider)
	check("disabled", "unavailable")
	exec(`UPDATE external_device_metadata_provider_configurations SET enabled=true WHERE id=$1`, provider)
	exec(`INSERT INTO external_device_metadata_sync_runs (id,provider_configuration_id,started_at,finished_at,outcome,failure_class)
	    VALUES ($1,$2,now(),now(),'failed','provider-unavailable')`, uuid.New(), provider)
	check("failed", "unavailable")
	if _, err := service.ReviewBreach(ctx, auditor, device, smart); !errors.Is(err, ErrForbidden) {
		t.Fatalf("auditor review: %v", err)
	}
	old := breach
	breach = uuid.NewString()
	if _, err := service.Accept(ctx, token, containmentReport(t, breach, "containment-breach", nil)); err != nil {
		t.Fatal(err)
	}
	if err := service.ClearBreach(ctx, owner, device, old, "Reviewed changes"); !errors.Is(err, ErrConflict) {
		t.Fatalf("old review: %v", err)
	}
	check("still failed", "unavailable")
	if err := service.ClearBreach(ctx, owner, device, breach, "Reviewed changes"); err != nil {
		t.Fatal(err)
	}
}
