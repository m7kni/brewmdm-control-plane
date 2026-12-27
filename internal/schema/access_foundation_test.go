package schema_test

import (
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// TestAccessFoundationAuditConstraintsAndViews validates AC6:
//   - access_decision_shape CHECK accepts audit entries built by the Go
//     constructors and rejects malformed rows;
//   - access_enrolment admits verified links and rejects suggested links;
//   - additive access_* tables and views coexist with release A writers;
//   - authz.Grantable() includes only the delegated capabilities.
func TestAccessFoundationAuditConstraintsAndViews(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	releaseA, _ := auditSchemaAt(t, currentSchemaCached(t), "323")
	h := testdb.StartWithSchema(t, releaseA)
	app := h.ApplicationPool()
	appender := audit.NewPostgresAppender()

	// Seed an active Owner and Operator using release A writer shapes.
	ownerID, operatorID := uuid.New(), uuid.New()
	mustExec(ctx, t, app, `INSERT INTO users(id,role,state) VALUES($1,'owner','active'),($2,'operator','active')`, ownerID, operatorID)

	tx, err := app.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	now := time.Now().UTC()

	// 1. Valid access.plan.confirmed event succeeds via audit.PostgresAppender.
	confirmedEntry, err := audit.NewAccessPlanConfirmed(ownerID, now)
	if err != nil {
		t.Fatalf("NewAccessPlanConfirmed: %v", err)
	}
	if err := appender.Append(ctx, tx, confirmedEntry); err != nil {
		t.Fatalf("Append access.plan.confirmed: %v", err)
	}

	// 2. Valid access.release.gains event succeeds via audit.PostgresAppender.
	gainsEntry, err := audit.NewAccessReleaseGains("09", []audit.AccessReleaseGain{
		{UserID: operatorID, AddedRoles: []string{"operator"}, AddedCapabilities: []string{"fleet.read"}},
	}, now)
	if err != nil {
		t.Fatalf("NewAccessReleaseGains: %v", err)
	}
	if err := appender.Append(ctx, tx, gainsEntry); err != nil {
		t.Fatalf("Append access.release.gains: %v", err)
	}

	// 3. Valid access.delivery.decision events (personal + system) succeed.
	targetID, subjectID, assignmentID := uuid.New(), uuid.New(), uuid.New()
	personalDecision, err := audit.NewAccessDeliveryDecision(audit.AccessDeliveryDecisionFact{
		RequestID:  subjectID,
		Actor:      uuid.NullUUID{UUID: operatorID, Valid: true},
		Target:     targetID,
		Assignment: uuid.NullUUID{UUID: assignmentID, Valid: true},
		Reason:     audit.AccessDeliveryAllowed,
		At:         now,
	})
	if err != nil {
		t.Fatalf("NewAccessDeliveryDecision personal: %v", err)
	}
	if err := appender.Append(ctx, tx, personalDecision); err != nil {
		t.Fatalf("Append personal access.delivery.decision: %v", err)
	}
	systemDecision, err := audit.NewAccessDeliveryDecision(audit.AccessDeliveryDecisionFact{
		RequestID: uuid.New(),
		Target:    targetID,
		Reason:    audit.AccessDeliveryExpired,
		At:        now,
	})
	if err != nil {
		t.Fatalf("NewAccessDeliveryDecision system: %v", err)
	}
	if err := appender.Append(ctx, tx, systemDecision); err != nil {
		t.Fatalf("Append system access.delivery.decision: %v", err)
	}

	// 4. Malformed audit rows violate access_decision_shape CHECK.
	for name, stmt := range map[string]string{
		"plan confirmed with non-empty data":       `INSERT INTO audit_events(event_type,actor_user_id,data) VALUES('access.plan.confirmed',$1,'{"extra":true}'::jsonb)`,
		"release gains with actor":                 `INSERT INTO audit_events(event_type,actor_user_id,data) VALUES('access.release.gains',$1,'{"release":"09","gains":[]}'::jsonb)`,
		"release gains unknown release":            `INSERT INTO audit_events(event_type,data) VALUES('access.release.gains','{"release":"08","gains":[]}'::jsonb)`,
		"delivery decision unknown reason":         `INSERT INTO audit_events(event_type,subject_id,actor_user_id,data) VALUES('access.delivery.decision',$1,$1,'{"target":"x","assignment":null,"approval":null,"tokenUse":null,"reason":"bogus"}'::jsonb)`,
		"delivery decision system with assignment": `INSERT INTO audit_events(event_type,subject_id,data) VALUES('access.delivery.decision',$1,'{"target":"x","assignment":"00000000-0000-0000-0000-000000000001","approval":null,"tokenUse":null,"reason":"allowed"}'::jsonb)`,
	} {
		sp, err := tx.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		var execErr error
		if name == "release gains unknown release" {
			_, execErr = sp.Exec(ctx, stmt)
		} else {
			_, execErr = sp.Exec(ctx, stmt, ownerID)
		}
		_ = sp.Rollback(ctx)
		if execErr == nil {
			t.Fatalf("%s: expected access_decision_shape CHECK violation", name)
		}
	}

	// 5. Verified vs suggested correlation links through access_enrolment in A.
	endpointID, groupID := uuid.New(), uuid.New()
	verifiedEnrolment, suggestedEnrolment := uuid.New(), uuid.New()
	for _, stmt := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,platform,homebrew_prefix) VALUES($1,'mac','test','active',$2,$3,'macos','/opt/homebrew')`, []any{endpointID, ownerID, now}},
		{`INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at) VALUES($1,'Scope Group',1,$2,$3,$3)`, []any{groupID, ownerID, now}},
		{`INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at) VALUES($1,1,'Scope Group',$2,$3,$4)`, []any{groupID, make([]byte, 32), ownerID, now}},
		{`INSERT INTO device_group_membership_spans(group_id,added_revision,endpoint_id) VALUES($1,1,$2)`, []any{groupID, endpointID}},
		{`INSERT INTO user_device_group_scopes(user_id,set_by_user_id,set_at) VALUES($1,$2,$3)`, []any{operatorID, ownerID, now}},
		{`INSERT INTO user_device_group_scope_groups(user_id,group_id) VALUES($1,$2)`, []any{operatorID, groupID}},
		{`INSERT INTO mdm_devices(device_channel_id) VALUES('af-verified'),('af-suggested')`, nil},
		{`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,topic,push_magic,token_hex,token_update_tally,last_seen_at) VALUES($1,'af-verified','af-verified','device',true,'topic','magic','aa',1,$3),($2,'af-suggested','af-suggested','device',true,'topic','magic','bb',1,$3)`, []any{verifiedEnrolment, suggestedEnrolment, now}},
		{`INSERT INTO mdm_agent_device_correlations(id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at) VALUES(gen_random_uuid(),'af-verified',$1,'verified','verified','{}'::jsonb,$2,$3),(gen_random_uuid(),'af-suggested',$1,'high','high','{}'::jsonb,$2,$3)`, []any{endpointID, make([]byte, 32), now}},
	} {
		if _, err := tx.Exec(ctx, stmt.sql, stmt.args...); err != nil {
			t.Fatalf("seed link check (%s): %v", stmt.sql, err)
		}
	}
	var verifiedOK, suggestedOK bool
	if err := tx.QueryRow(ctx, `SELECT
		public.access_enrolment($1::uuid, ARRAY[$1::uuid], false, NULL::uuid[], $2::uuid),
		public.access_enrolment($1::uuid, ARRAY[$1::uuid], false, NULL::uuid[], $3::uuid)`,
		operatorID, verifiedEnrolment, suggestedEnrolment).Scan(&verifiedOK, &suggestedOK); err != nil {
		t.Fatalf("access_enrolment check: %v", err)
	}
	if !verifiedOK || suggestedOK {
		t.Fatalf("access_enrolment verified=%t suggested=%t, want true/false", verifiedOK, suggestedOK)
	}

	// 6. Issue #84 (step 03) delegates script, software and device capabilities
	// into authz.Grantable() while preset-only and owner-reserved capabilities
	// remain excluded.
	grantable := authz.Grantable()
	for _, included := range []authz.Capability{
		authz.ScriptsRun, authz.ScriptsManage, authz.SoftwareManage,
		authz.DeviceSecretsReveal, authz.MDMCommandsCancel, authz.DiagnosticsManage,
	} {
		if !grantable.Has(included) {
			t.Fatalf("authz.Grantable() must include %q after issue #84", included)
		}
	}
	for _, excluded := range []authz.Capability{authz.AccessMutate, authz.GovernanceMutate} {
		if grantable.Has(excluded) {
			t.Fatalf("authz.Grantable() must not include %q", excluded)
		}
	}
}
