package managedscript_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/access"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/managedscript"
	"github.com/m7kni/brewmdm-control-plane/internal/scriptwork"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb/rolefixture"
	"github.com/m7kni/brewmdm-protocol/go/protocol"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
)

type stubScriptSigner struct{}

func (stubScriptSigner) ScriptWorkKey(context.Context, pgx.Tx, uuid.UUID) (int64, string, error) {
	return 1, "", nil
}

func (stubScriptSigner) SignScriptWork(context.Context, pgx.Tx, int64, uuid.UUID, []byte) (string, error) {
	return base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x07}, 64)), nil
}

type approvalScopeFixture struct {
	t          *testing.T
	ctx        context.Context
	harness    *testdb.Harness
	scripts    *managedscript.Service
	work       *scriptwork.Service
	tokens     *apitoken.Service
	people     *access.Service
	owner      auth.Session
	instanceID uuid.UUID
}

func startApprovalScopeFixture(t *testing.T) *approvalScopeFixture {
	t.Helper()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatalf("load schema: %v", err)
	}
	h := testdb.StartWithSchema(t, source)
	ctx := t.Context()
	tokens, err := apitoken.NewServiceWithRateLimit(h.ApplicationPool(), apitoken.RateLimit{Requests: 1000, Window: time.Minute})
	if err != nil {
		t.Fatalf("apitoken service: %v", err)
	}
	f := &approvalScopeFixture{
		t:       t,
		ctx:     ctx,
		harness: h,
		scripts: managedscript.NewService(h.ApplicationPool()),
		work:    scriptwork.NewService(h.ApplicationPool(), stubScriptSigner{}),
		tokens:  tokens,
		people:  access.NewService(h.ApplicationPool(), audit.NewPostgresAppender()),
	}
	f.owner = f.user(authz.Owner)
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT instance_id FROM brewmdm_instance_identity WHERE singleton`).Scan(&f.instanceID); err != nil {
		t.Fatalf("read instance id: %v", err)
	}
	return f
}

func (f *approvalScopeFixture) user(role authz.Role) auth.Session {
	f.t.Helper()
	pool := f.harness.ApplicationPool()
	userID, err := rolefixture.Create(f.ctx, pool, rolefixture.RoleSpec{Role: string(role), Source: "local"})
	if err != nil {
		f.t.Fatalf("seed %s: %v", role, err)
	}
	sessionID := uuid.New()
	token := sha256.Sum256([]byte("approval-scope-token-" + sessionID.String()))
	csrf := sha256.Sum256([]byte("approval-scope-csrf-" + sessionID.String()))
	if _, err := pool.Exec(f.ctx, `INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,created_at,last_seen_at,idle_expires_at,absolute_expires_at)
		VALUES($1,$2,'general',$3,$4,clock_timestamp(),clock_timestamp(),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '3 hours')`,
		sessionID, userID, token[:], csrf[:]); err != nil {
		f.t.Fatalf("seed session: %v", err)
	}
	testdb.SignIn(f.ctx, f.t, pool, sessionID)
	return auth.Session{ID: sessionID.String(), UserID: userID.String(), Scope: authz.GeneralSession}
}

func (f *approvalScopeFixture) readAssignments(session auth.Session) access.AssignmentProjection {
	f.t.Helper()
	var current access.AssignmentProjection
	if err := pgx.BeginTxFunc(f.ctx, f.harness.ApplicationPool(), pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		var err error
		current, err = access.ReadAssignments(f.ctx, tx, session.UserID)
		return err
	}); err != nil {
		f.t.Fatalf("read assignments for %s: %v", session.UserID, err)
	}
	if len(current.Assignments) != 1 || current.Version == "" || current.Assignments[0].ID == "" {
		f.t.Fatalf("assignments for %s = %+v, want one versioned assignment", session.UserID, current)
	}
	return current
}

func (f *approvalScopeFixture) assignInGroup(session auth.Session, role authz.Role, group uuid.UUID) string {
	f.t.Helper()
	before := f.readAssignments(session)
	choice := access.RoleChoice{Role: role, Scope: access.Scope{Kind: "groups", DeviceGroupIDs: []string{group.String()}}}
	saved, err := f.people.SetAssignments(f.ctx, f.owner, session.UserID, access.AssignmentSet{
		ExpectedVersion: before.Version,
		Assignments:     []access.RoleChoice{choice},
	})
	if err != nil {
		f.t.Fatalf("set %s assignment for %s: %v", role, session.UserID, err)
	}
	after := f.readAssignments(session)
	actual := after.Assignments[0]
	if after.Version == before.Version || after.Version != saved.Version || actual.Role != role ||
		actual.Scope.Kind != choice.Scope.Kind || !slices.Equal(actual.Scope.DeviceGroupIDs, choice.Scope.DeviceGroupIDs) {
		f.t.Fatalf("read back %s assignment for %s: %+v, want %s on group %s at a new version", role, session.UserID, after, role, group)
	}
	return actual.ID
}

func (f *approvalScopeFixture) mac(name string) (uuid.UUID, endpoint.SessionTokenDigest) {
	f.t.Helper()
	deviceID, keyID, challengeID, sessionID := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	tokenDigest := sha256.Sum256([]byte("approval-scope-mac-" + deviceID.String()))
	pool := f.harness.ApplicationPool()
	if _, err := pool.Exec(f.ctx, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,authority_version,created_at,platform,homebrew_prefix)
		VALUES($1,$2,'test','active',$3,1,clock_timestamp(),'macos','/opt/homebrew')`, deviceID, name, f.owner.UserID); err != nil {
		f.t.Fatalf("seed mac: %v", err)
	}
	if _, err := pool.Exec(f.ctx, `INSERT INTO device_keys(id,device_id,generation,public_key,status,created_at) VALUES($1,$2,1,$3,'active',clock_timestamp())`,
		keyID, deviceID, bytes.Repeat([]byte{0x04}, 65)); err != nil {
		f.t.Fatalf("seed device key: %v", err)
	}
	if _, err := pool.Exec(f.ctx, `INSERT INTO device_authentication_challenges(id,device_id,key_id,challenge_digest,body_digest,reader_capabilities,purpose,status,issued_at,expires_at,consumed_at)
		VALUES($1,$2,$3,$4,$4,ARRAY[]::text[],'device-session','consumed',clock_timestamp(),clock_timestamp()+interval '5 minutes',clock_timestamp())`,
		challengeID, deviceID, keyID, bytes.Repeat([]byte{0x02}, 32)); err != nil {
		f.t.Fatalf("seed challenge: %v", err)
	}
	if _, err := pool.Exec(f.ctx, `INSERT INTO device_sessions(id,device_id,key_id,authentication_challenge_id,reader_capabilities,token_digest,status,created_at,last_seen_at,idle_expires_at,absolute_expires_at)
		VALUES($1,$2,$3,$4,ARRAY[]::text[],$5,'active',clock_timestamp(),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '3 hours')`,
		sessionID, deviceID, keyID, challengeID, tokenDigest[:]); err != nil {
		f.t.Fatalf("seed device session: %v", err)
	}
	return deviceID, endpoint.SessionTokenDigest(tokenDigest[:])
}

func (f *approvalScopeFixture) group(name string, members ...uuid.UUID) uuid.UUID {
	f.t.Helper()
	groupID := uuid.New()
	digest := sha256.Sum256([]byte(fmt.Sprintf("%s-1", groupID)))
	if err := pgx.BeginFunc(f.ctx, f.harness.MigrationPool(), func(tx pgx.Tx) error {
		if _, err := tx.Exec(f.ctx, `INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at) VALUES($1,$2,1,$3,clock_timestamp(),clock_timestamp())`,
			groupID, name, f.owner.UserID); err != nil {
			return err
		}
		if _, err := tx.Exec(f.ctx, `INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at) VALUES($1,1,$2,$3,$4,clock_timestamp())`,
			groupID, name, digest[:], f.owner.UserID); err != nil {
			return err
		}
		for _, member := range members {
			if _, err := tx.Exec(f.ctx, `INSERT INTO device_group_membership_spans(group_id,added_revision,endpoint_id) VALUES($1,1,$2)`, groupID, member); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		f.t.Fatalf("seed group: %v", err)
	}
	return groupID
}

func (f *approvalScopeFixture) setGroupMembers(groupID uuid.UUID, name string, revision int64, members ...uuid.UUID) {
	f.t.Helper()
	digest := sha256.Sum256([]byte(fmt.Sprintf("%s-%d", groupID, revision)))
	if err := pgx.BeginFunc(f.ctx, f.harness.MigrationPool(), func(tx pgx.Tx) error {
		if _, err := tx.Exec(f.ctx, `INSERT INTO device_group_revisions(group_id,revision,previous_revision,name_snapshot,membership_digest,created_by_user_id,created_at) VALUES($1,$2,$3,$4,$5,$6,clock_timestamp())`,
			groupID, revision, revision-1, name, digest[:], f.owner.UserID); err != nil {
			return err
		}
		if _, err := tx.Exec(f.ctx, `UPDATE device_groups SET current_revision=$2,updated_at=clock_timestamp() WHERE id=$1`, groupID, revision); err != nil {
			return err
		}
		if _, err := tx.Exec(f.ctx, `SELECT end_device_group_memberships($1,$2,NULL,NULL)`, groupID, revision); err != nil {
			return err
		}
		for _, member := range members {
			if _, err := tx.Exec(f.ctx, `INSERT INTO device_group_membership_spans(group_id,added_revision,endpoint_id) VALUES($1,$2,$3)`, groupID, revision, member); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		f.t.Fatalf("update group %s rev %d: %v", groupID, revision, err)
	}
}

func (f *approvalScopeFixture) ageDocument(mac uuid.UUID) {
	f.t.Helper()
	if _, err := f.harness.AdminPool().Exec(f.ctx, `UPDATE script_work_documents SET signed_at=signed_at-interval '2 minutes' WHERE device_id=$1 AND superseded_at IS NULL`, mac); err != nil {
		f.t.Fatalf("age document for %s: %v", mac, err)
	}
}

func (f *approvalScopeFixture) fetchWork(token endpoint.SessionTokenDigest) protocol.ScriptWorkPayloadV1 {
	f.t.Helper()
	return f.fetchWorkWithContext(f.ctx, token)
}

func (f *approvalScopeFixture) fetchWorkWithContext(ctx context.Context, token endpoint.SessionTokenDigest) protocol.ScriptWorkPayloadV1 {
	f.t.Helper()
	doc, err := f.work.Work(ctx, token, nil)
	if err != nil {
		f.t.Fatalf("scriptwork.Work: %v", err)
	}
	if doc == nil {
		return protocol.ScriptWorkPayloadV1{}
	}
	var env struct {
		Payload string `json:"payload"`
	}
	if err := json.Unmarshal(doc.Envelope, &env); err != nil {
		f.t.Fatalf("decode envelope: %v", err)
	}
	rawPayload, err := base64.RawURLEncoding.DecodeString(env.Payload)
	if err != nil {
		f.t.Fatalf("decode payload base64url: %v", err)
	}
	payload, err := protocol.DecodeScriptWorkPayloadV1(rawPayload)
	if err != nil {
		f.t.Fatalf("decode payload: %v", err)
	}
	return payload
}

func (f *approvalScopeFixture) recordRun(token endpoint.SessionTokenDigest, payload protocol.ScriptWorkPayloadV1, entry protocol.ScriptWorkEntryV1, exitCode uint64, stdout string) scriptwork.Receipt {
	f.t.Helper()
	started := payload.IssuedAt
	finished := payload.IssuedAt + 10
	run := protocol.ScriptWorkRunV1{
		SchemaVersion:   1,
		InstanceID:      payload.InstanceID,
		DeviceKeySHA256: payload.DeviceKeySHA256,
		IssuedAt:        payload.IssuedAt,
		RunID:           uuid.NewString(),
		EntryID:         entry.EntryID,
		ScriptID:        entry.ScriptID,
		Revision:        entry.Revision,
		Purpose:         entry.Purpose,
		Trigger:         entry.Trigger,
		RunAs:           entry.RunAs,
		Outcome:         protocol.ScriptWorkV1OutcomeExited,
		ExitCode:        &exitCode,
		StartedAt:       &started,
		FinishedAt:      &finished,
		Stdout:          stdout,
	}
	raw, err := json.Marshal(run)
	if err != nil {
		f.t.Fatalf("marshal run: %v", err)
	}
	receipt, err := f.work.Record(f.ctx, token, raw)
	if err != nil {
		f.t.Fatalf("scriptwork.Record: %v", err)
	}
	return receipt
}

func (f *approvalScopeFixture) createScript(name, body string) managedscript.Script {
	f.t.Helper()
	script, err := f.scripts.Create(f.ctx, f.owner, managedscript.CreateInput{
		Name: name,
		Draft: managedscript.Draft{
			Interpreter:          "zsh",
			ExecutionContext:     managedscript.ContextRoot,
			Body:                 body,
			Parameters:           []managedscript.Parameter{{Name: "PARAM_ENV_MODE", Value: "SAFE-VALUE-NOT-AUDITED"}},
			TimeoutMilliseconds:  30000,
			OutputBytesPerStream: 4096,
		},
	})
	if err != nil {
		f.t.Fatalf("create script %s: %v", name, err)
	}
	return script
}

type deliveryDecisionAudit struct {
	Actor      string
	Subject    string
	Target     string
	Assignment string
	Approval   string
	TokenUse   string
	Reason     string
	Raw        string
}

func (f *approvalScopeFixture) deliveryAudits(requestID string) []deliveryDecisionAudit {
	f.t.Helper()
	rows, err := f.harness.ApplicationPool().Query(f.ctx, `SELECT COALESCE(actor_user_id::text,''), subject_id::text,
		data->>'target', COALESCE(data->>'assignment',''), COALESCE(data->>'approval',''), COALESCE(data->>'tokenUse',''),
		data->>'reason', data::text
		FROM audit_events
		WHERE event_type='access.delivery.decision' AND subject_id=$1
		ORDER BY occurred_at, id`, requestID)
	if err != nil {
		f.t.Fatalf("query delivery audits: %v", err)
	}
	defer rows.Close()
	var out []deliveryDecisionAudit
	for rows.Next() {
		var row deliveryDecisionAudit
		if err := rows.Scan(&row.Actor, &row.Subject, &row.Target, &row.Assignment, &row.Approval, &row.TokenUse, &row.Reason, &row.Raw); err != nil {
			f.t.Fatalf("scan delivery audit: %v", err)
		}
		out = append(out, row)
	}
	if rows.Err() != nil {
		f.t.Fatalf("iterate delivery audits: %v", rows.Err())
	}
	return out
}

func (f *approvalScopeFixture) wantRequesterEnded(requestID string) {
	f.t.Helper()
	var closedReason string
	if err := f.harness.ApplicationPool().QueryRow(f.ctx, `SELECT COALESCE(closed_reason,'') FROM managed_script_run_requests WHERE id=$1 AND completed_at IS NOT NULL`, requestID).Scan(&closedReason); err != nil {
		f.t.Fatalf("read closed request %s: %v", requestID, err)
	}
	if closedReason != "requester-ended" {
		f.t.Fatalf("request %s closed_reason = %q, want requester-ended", requestID, closedReason)
	}
}

func entryIDs(payload protocol.ScriptWorkPayloadV1) []string {
	ids := make([]string, 0, len(payload.Entries))
	for _, e := range payload.Entries {
		ids = append(ids, e.EntryID)
	}
	return ids
}

// The meter provider is process-wide, so callers must not run in parallel.
func trackDeliveryDeferrals(t *testing.T) *sdkmetric.ManualReader {
	t.Helper()
	reader := sdkmetric.NewManualReader()
	provider := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	prevProvider := otel.GetMeterProvider()
	otel.SetMeterProvider(provider)
	t.Cleanup(func() {
		otel.SetMeterProvider(prevProvider)
		_ = provider.Shutdown(context.Background())
	})
	return reader
}

func collectDeliveryDeferredCounts(t *testing.T, reader *sdkmetric.ManualReader) map[string]int64 {
	t.Helper()
	var rm metricdata.ResourceMetrics
	if err := reader.Collect(t.Context(), &rm); err != nil {
		t.Fatalf("collect metrics: %v", err)
	}
	counts := map[string]int64{}
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			if m.Name != "brewmdm.delivery.deferred" {
				continue
			}
			sum, ok := m.Data.(metricdata.Sum[int64])
			if !ok {
				t.Fatalf("brewmdm.delivery.deferred data type = %T, want Sum[int64]", m.Data)
			}
			for _, dp := range sum.DataPoints {
				val, ok := dp.Attributes.Value(attribute.Key("reason"))
				if !ok {
					t.Fatalf("missing reason attribute on brewmdm.delivery.deferred")
				}
				counts[val.AsString()] += dp.Value
			}
		}
	}
	return counts
}

// Issue #88 AC2, AC3, AC4, AC5: lab-approved script queued by office-only
// Operators on an office Mac, delivered and rechecked on cached documents for
// group move, lost role, expired credential, replacement approval, withdrawal
// of last approval, independent surviving requester, scheduled/retry group
// isolation, and late receipt without restoring access.
func TestManagedScriptApprovalScopeDeliveryAuditAndRecheck(t *testing.T) {
	reader := trackDeliveryDeferrals(t)
	f := startApprovalScopeFixture(t)

	labMac, labToken := f.mac("Lab Mac")
	officeMac, officeToken := f.mac("Office Mac")
	labGroup := f.group("Lab Group", labMac)
	labAltGroup := f.group("Lab Alt Group", labMac)
	officeGroup := f.group("Office Group", officeMac)

	officeOpA := f.user(authz.Operator)
	officeOpB := f.user(authz.Operator)
	officeAssignmentA := f.assignInGroup(officeOpA, authz.Operator, officeGroup)
	officeAssignmentB := f.assignInGroup(officeOpB, authz.Operator, officeGroup)

	// Scheduled lab assignment (once + retry_count=1) approves rev 1.
	script := f.createScript("Cross-Group Approved", "echo BODY-MUST-NEVER-BE-AUDITED")
	assignments, err := f.scripts.SetAssignments(f.ctx, f.owner, script.ID, []managedscript.AssignmentInput{{
		ApprovedRevision: 1,
		GroupID:          labGroup.String(),
		Frequency:        managedscript.FrequencyOnce,
		RetryCount:       1,
	}})
	if err != nil || len(assignments) != 1 {
		t.Fatalf("assign to lab: %v (%+v)", err, assignments)
	}
	labApproval1 := assignments[0].ID

	// AC5: Scheduled work reaches labMac, NEVER officeMac outside lab.
	if got := f.fetchWork(officeToken); len(got.Entries) != 0 {
		t.Fatalf("officeMac outside lab received scheduled work: %+v", got.Entries)
	}
	labCtx := auth.NewDeliveryFixture(t)(f.ctx)
	labPayload := f.fetchWorkWithContext(labCtx, labToken)
	if len(labPayload.Entries) != 1 || labPayload.Entries[0].Trigger != managedscript.TriggerAssignment {
		t.Fatalf("labMac scheduled work = %+v, want 1 assignment entry", labPayload.Entries)
	}
	// Failed scheduled run on labMac queues an automatic retry on labMac only.
	f.recordRun(labToken, labPayload, labPayload.Entries[0], 1, "lab failed")
	// Additions wait for the 1-minute signing period; advance labMac's cached doc.
	f.ageDocument(labMac)
	labRetryPayload := f.fetchWorkWithContext(labCtx, labToken)
	if !slices.ContainsFunc(labRetryPayload.Entries, func(e protocol.ScriptWorkEntryV1) bool {
		return e.ScriptID == script.ID && e.Trigger == managedscript.TriggerRetry
	}) {
		t.Fatalf("labMac expected automatic retry after failed scheduled run, got %+v", labRetryPayload.Entries)
	}
	if got := f.fetchWork(officeToken); len(got.Entries) != 0 {
		t.Fatalf("officeMac must not receive lab automatic retries: %+v", got.Entries)
	}

	// AC2 & AC4: Office Operator A queues Run now on officeMac outside lab.
	reqsA, err := f.scripts.RunNow(f.ctx, officeOpA, script.ID, []string{officeMac.String()}, 1)
	if err != nil || len(reqsA) != 1 {
		t.Fatalf("officeOpA RunNow: %v (%+v)", err, reqsA)
	}
	reqAID := reqsA[0].ID

	// Fetch fresh work on officeMac -> delivers Run now entry and writes linked delivery audit.
	officePayload := f.fetchWork(officeToken)
	if !slices.Contains(entryIDs(officePayload), reqAID) {
		t.Fatalf("officeMac did not receive run-now %s: %+v", reqAID, officePayload.Entries)
	}
	audits := f.deliveryAudits(reqAID)
	if len(audits) != 2 {
		t.Fatalf("expected 2 access.delivery.decision audits (queue + delivery) for %s, got %d: %+v", reqAID, len(audits), audits)
	}
	for idx, a := range audits {
		if a.Actor != officeOpA.UserID || a.Target != officeMac.String() || a.Assignment != officeAssignmentA || a.Approval != labApproval1 || a.Reason != "allowed" {
			t.Fatalf("audit[%d] = %+v, want actor=%s assignment=%s target=%s approval=%s reason=allowed", idx, a, officeOpA.UserID, officeAssignmentA, officeMac, labApproval1)
		}
		for _, forbidden := range []string{"BODY-MUST-NEVER-BE-AUDITED", "SAFE-VALUE-NOT-AUDITED"} {
			if strings.Contains(a.Raw, forbidden) {
				t.Fatalf("audit[%d] leaked %q: %s", idx, forbidden, a.Raw)
			}
		}
	}

	// AC3: Swapping labApproval1 for a different live approval (labAltGroup)
	// for the SAME revision keeps the cached request alive and records the new approval.
	assignments2, err := f.scripts.SetAssignments(f.ctx, f.owner, script.ID, []managedscript.AssignmentInput{{
		ApprovedRevision: 1,
		GroupID:          labAltGroup.String(),
		Frequency:        managedscript.FrequencyOnDemand,
	}})
	if err != nil || len(assignments2) != 1 {
		t.Fatalf("swap lab approval: %v", err)
	}
	labApproval2 := assignments2[0].ID
	if labApproval2 == labApproval1 {
		t.Fatal("replacement approval must have a distinct id")
	}
	// Cached document fetch (within 1-minute signing window) still serves reqAID
	// and audits the replacement live approval basis.
	cachedPayload := f.fetchWork(officeToken)
	if cachedPayload.IssuedAt != officePayload.IssuedAt || !slices.Equal(entryIDs(cachedPayload), []string{reqAID}) {
		t.Fatalf("replacement approval must keep %s in the same cached document: %+v", reqAID, cachedPayload.Entries)
	}
	audits = f.deliveryAudits(reqAID)
	if !slices.ContainsFunc(audits, func(a deliveryDecisionAudit) bool {
		return a.Approval == labApproval2 && a.Reason == "allowed" && a.Actor == officeOpA.UserID && a.Assignment == officeAssignmentA
	}) {
		t.Fatalf("expected delivery audit recording replacement approval %s, got %+v", labApproval2, audits)
	}

	// AC3: Independent requester B joins the same run; requester A then loses
	// their role -> A's row closes while B keeps the run alive on cached fetch.
	reqsB, err := f.scripts.RunNow(f.ctx, officeOpB, script.ID, []string{officeMac.String()}, 1)
	if err != nil || len(reqsB) != 1 || reqsB[0].ID != reqAID {
		t.Fatalf("officeOpB join RunNow: %v (%+v)", err, reqsB)
	}
	var reqBRowID string
	if err := f.harness.ApplicationPool().QueryRow(f.ctx, `SELECT id::text FROM managed_script_run_requests WHERE script_id=$1 AND device_id=$2 AND requested_by_user_id=$3 AND completed_at IS NULL`,
		script.ID, officeMac, officeOpB.UserID).Scan(&reqBRowID); err != nil {
		t.Fatalf("read officeOpB row id: %v", err)
	}
	f.assignInGroup(officeOpA, authz.Auditor, officeGroup)
	cachedAfterDemotion := f.fetchWork(officeToken)
	if cachedAfterDemotion.IssuedAt != officePayload.IssuedAt || !slices.Equal(entryIDs(cachedAfterDemotion), []string{reqAID}) {
		t.Fatalf("surviving officeOpB should keep exactly %s in the same cached document: %+v", reqAID, cachedAfterDemotion.Entries)
	}
	f.wantRequesterEnded(reqAID)
	bAudits := f.deliveryAudits(reqBRowID)
	if len(bAudits) != 2 {
		t.Fatalf("expected queue and surviving officeOpB delivery audits for %s, got %+v", reqBRowID, bAudits)
	}
	for idx, a := range bAudits {
		if a.Actor != officeOpB.UserID || a.Target != officeMac.String() || a.Assignment != officeAssignmentB || a.Approval != labApproval2 || a.Reason != "allowed" {
			t.Fatalf("officeOpB audit[%d] = %+v, want actor=%s assignment=%s target=%s approval=%s reason=allowed", idx, a, officeOpB.UserID, officeAssignmentB, officeMac, labApproval2)
		}
	}

	// AC5: Already issued work accepts a late receipt even after officeOpB
	// also loses access, without restoring officeOpA's or officeOpB's access.
	f.assignInGroup(officeOpB, authz.Auditor, officeGroup)
	// Cached fetch now withdraws reqAID immediately because no authorised requester remains.
	withdrawnPayload := f.fetchWork(officeToken)
	if slices.Contains(entryIDs(withdrawnPayload), reqAID) {
		t.Fatalf("cached fetch must withdraw %s once last requester loses role: %+v", reqAID, withdrawnPayload.Entries)
	}
	f.wantRequesterEnded(reqBRowID)
	receipt := f.recordRun(officeToken, cachedAfterDemotion, cachedAfterDemotion.Entries[0], 0, "ran before withdrawal")
	if receipt.Status != scriptwork.StatusRecorded {
		t.Fatalf("late receipt status = %q, want recorded", receipt.Status)
	}
	for _, former := range []auth.Session{officeOpA, officeOpB} {
		if _, err := f.scripts.List(f.ctx, former); !errors.Is(err, managedscript.ErrForbidden) {
			t.Fatalf("former requester %s List after late receipt = %v, want ErrForbidden", former.UserID, err)
		}
		if _, err := f.scripts.RunNow(f.ctx, former, script.ID, []string{officeMac.String()}, 1); !errors.Is(err, managedscript.ErrForbidden) {
			t.Fatalf("former requester %s RunNow after late receipt = %v, want ErrForbidden", former.UserID, err)
		}
	}

	// AC3: Cached document recheck on group move out of reach ends request with scope-ended.
	officeOpC := f.user(authz.Operator)
	f.assignInGroup(officeOpC, authz.Operator, officeGroup)
	reqsMove, err := f.scripts.RunNow(f.ctx, officeOpC, script.ID, []string{officeMac.String()}, 1)
	if err != nil || len(reqsMove) != 1 {
		t.Fatalf("officeOpC RunNow: %v", err)
	}
	moveReqID := reqsMove[0].ID
	// Deliver first (populates cache).
	f.ageDocument(officeMac)
	if p := f.fetchWork(officeToken); !slices.Contains(entryIDs(p), moveReqID) {
		t.Fatalf("expected moveReqID %s before group move, got %+v", moveReqID, p.Entries)
	}
	// Move officeMac out of officeGroup within the 1-minute cache window.
	f.setGroupMembers(officeGroup, "Office Group", 2)
	if p := f.fetchWork(officeToken); slices.Contains(entryIDs(p), moveReqID) {
		t.Fatalf("cached fetch must drop %s after group move out of reach: %+v", moveReqID, p.Entries)
	}
	var moveClosed string
	if err := f.harness.ApplicationPool().QueryRow(f.ctx, `SELECT COALESCE(closed_reason,'') FROM managed_script_run_requests WHERE id=$1`, moveReqID).Scan(&moveClosed); err != nil {
		t.Fatalf("read moveClosed: %v", err)
	}
	if moveClosed != "scope-ended" {
		t.Fatalf("group move closed_reason = %q, want scope-ended", moveClosed)
	}

	// Restore officeMac to officeGroup for withdrawal & expired-credential checks.
	f.setGroupMembers(officeGroup, "Office Group", 3, officeMac)

	// AC3: Withdrawal of last approval ends pending request with approval-ended.
	reqsWithdraw, err := f.scripts.RunNow(f.ctx, officeOpC, script.ID, []string{officeMac.String()}, 1)
	if err != nil || len(reqsWithdraw) != 1 {
		t.Fatalf("officeOpC RunNow before withdrawal: %v", err)
	}
	withdrawReqID := reqsWithdraw[0].ID
	f.ageDocument(officeMac)
	if p := f.fetchWork(officeToken); !slices.Contains(entryIDs(p), withdrawReqID) {
		t.Fatalf("expected withdrawReqID %s before approval withdrawal", withdrawReqID)
	}
	if _, err := f.scripts.SetAssignments(f.ctx, f.owner, script.ID, nil); err != nil {
		t.Fatalf("withdraw last approval: %v", err)
	}
	afterWithdrawal := f.fetchWork(officeToken)
	if slices.Contains(entryIDs(afterWithdrawal), withdrawReqID) {
		t.Fatalf("cached fetch must drop %s after last approval withdrawn", withdrawReqID)
	}
	var withdrawClosed string
	if err := f.harness.ApplicationPool().QueryRow(f.ctx, `SELECT COALESCE(closed_reason,'') FROM managed_script_run_requests WHERE id=$1`, withdrawReqID).Scan(&withdrawClosed); err != nil {
		t.Fatalf("read withdrawClosed: %v", err)
	}
	if withdrawClosed != "approval-ended" {
		t.Fatalf("approval withdrawal closed_reason = %q, want approval-ended", withdrawClosed)
	}

	// AC3: Expired agent credential ends request with credential-ended audit on cached fetch.
	if _, err := f.scripts.SetAssignments(f.ctx, f.owner, script.ID, []managedscript.AssignmentInput{{
		ApprovedRevision: 1,
		GroupID:          labGroup.String(),
		Frequency:        managedscript.FrequencyOnDemand,
	}}); err != nil {
		t.Fatalf("re-approve in lab: %v", err)
	}
	minted, err := f.tokens.Mint(f.ctx, f.owner, apitoken.MintInput{
		Name:      "expiring script agent",
		Scopes:    []apitoken.Scope{apitoken.AgentOperations},
		ExpiresAt: time.Now().Add(time.Hour),
	})
	if err != nil {
		t.Fatalf("mint agent token: %v", err)
	}
	admitted, err := f.tokens.AdmitAgent(f.ctx, minted.Secret, "POST /api/v1/scripts/{scriptId}/runs")
	if err != nil {
		t.Fatalf("admit agent: %v", err)
	}
	agentSession := auth.Session{
		UserID: f.owner.UserID,
		AgentGrant: &auth.AgentGrant{
			TokenID:    uuid.MustParse(admitted.TokenID),
			UseID:      admitted.UseID,
			Capability: authz.ScriptsRun,
		},
	}
	reqsAgent, err := f.scripts.RunNow(f.ctx, agentSession, script.ID, []string{officeMac.String()}, 1)
	if err != nil || len(reqsAgent) != 1 {
		t.Fatalf("agent RunNow: %v", err)
	}
	agentReqID := reqsAgent[0].ID
	f.ageDocument(officeMac)
	before := collectDeliveryDeferredCounts(t, reader)
	agentPayload := f.fetchWork(officeToken)
	after := collectDeliveryDeferredCounts(t, reader)
	// The only candidate can miss its delivery budget. A timeout must
	// leave the empty document unchanged and the request queued, without
	// a handoff. The next check-in is still due without ageing it again.
	if after["timeout"]-before["timeout"] == 1 {
		var pending bool
		if err := f.harness.ApplicationPool().QueryRow(f.ctx, `SELECT completed_at IS NULL AND closed_reason IS NULL
			FROM managed_script_run_requests WHERE id=$1`, agentReqID).Scan(&pending); err != nil {
			t.Fatalf("read deferred agent request: %v", err)
		}
		if !pending || len(f.deliveryAudits(agentReqID)) != 1 || len(agentPayload.Entries) != 0 || agentPayload.IssuedAt != afterWithdrawal.IssuedAt {
			t.Fatal("delivery timeout must leave the agent request pending and the empty document unchanged")
		}
		t.Log("agent delivery timed out; checking the next device check-in")
		agentPayload = f.fetchWork(officeToken)
		after = collectDeliveryDeferredCounts(t, reader)
	}
	if !slices.Equal(entryIDs(agentPayload), []string{agentReqID}) {
		t.Fatalf("expected agentReqID %s before credential expiry, got %v; deferrals before=%v after=%v, audits=%+v", agentReqID, entryIDs(agentPayload), before, after, f.deliveryAudits(agentReqID))
	}
	agentAudits := f.deliveryAudits(agentReqID)
	if len(agentAudits) != 2 {
		t.Fatalf("expected queue and delivery audits before credential expiry, got %+v", agentAudits)
	}
	for _, a := range agentAudits {
		if a.Reason != "allowed" || a.TokenUse != admitted.UseID.String() || a.Target != officeMac.String() {
			t.Fatalf("unexpected agent audit before credential expiry: %+v", a)
		}
	}
	if _, err := f.harness.AdminPool().Exec(f.ctx, `UPDATE api_tokens SET created_at=clock_timestamp()-interval '2 minutes', expires_at=clock_timestamp()-interval '1 second' WHERE id=$1`, minted.Token.ID); err != nil {
		t.Fatalf("expire agent token: %v", err)
	}
	if p := f.fetchWork(officeToken); slices.Contains(entryIDs(p), agentReqID) {
		t.Fatalf("cached fetch must drop %s after agent credential expired", agentReqID)
	}
	if !slices.ContainsFunc(f.deliveryAudits(agentReqID), func(a deliveryDecisionAudit) bool {
		return a.Reason == "credential-ended" && a.TokenUse == admitted.UseID.String()
	}) {
		t.Fatalf("expected credential-ended delivery audit for %s, got %+v", agentReqID, f.deliveryAudits(agentReqID))
	}
}

// Issue #88 AC6: step 06's delivery check handles fresh and cached script work
// without an extra retry loop or deferral counter. Contention on entry 1 defers
// entry 1 (counting exactly one busy deferral) and lets entry 2 proceed in the
// same fetch; releasing the lock lets entry 1 deliver on the next check-in.
func TestManagedScriptDeliveryContentionDefersOneEntryAndLetsNextProceed(t *testing.T) {
	reader := trackDeliveryDeferrals(t)

	f := startApprovalScopeFixture(t)
	labMac, _ := f.mac("Contention Lab Mac")
	officeMac, officeToken := f.mac("Contention Office Mac")
	labGroup := f.group("Contention Lab", labMac)
	officeGroup := f.group("Contention Office", officeMac)

	opA := f.user(authz.Operator)
	opB := f.user(authz.Operator)
	f.assignInGroup(opA, authz.Operator, officeGroup)
	f.assignInGroup(opB, authz.Operator, officeGroup)

	scriptA := f.createScript("Contended Script A", "echo a")
	scriptB := f.createScript("Uncontended Script B", "echo b")
	for _, s := range []managedscript.Script{scriptA, scriptB} {
		if _, err := f.scripts.SetAssignments(f.ctx, f.owner, s.ID, []managedscript.AssignmentInput{{
			ApprovedRevision: 1,
			GroupID:          labGroup.String(),
			Frequency:        managedscript.FrequencyOnDemand,
		}}); err != nil {
			t.Fatalf("approve %s: %v", s.Name, err)
		}
	}

	reqsA, err := f.scripts.RunNow(f.ctx, opA, scriptA.ID, []string{officeMac.String()}, 1)
	if err != nil || len(reqsA) != 1 {
		t.Fatalf("queue script A: %v", err)
	}
	reqsB, err := f.scripts.RunNow(f.ctx, opB, scriptB.ID, []string{officeMac.String()}, 1)
	if err != nil || len(reqsB) != 1 {
		t.Fatalf("queue script B: %v", err)
	}
	entryA, entryB := reqsA[0].ID, reqsB[0].ID

	// Fresh fetch: hold a FOR UPDATE lock on opA's user row so CheckDeliveryWith
	// hits 55P03 on entryA while entryB proceeds cleanly in the same fetch.
	lockTx, err := f.harness.AdminPool().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lockTx.Rollback(context.Background()) }()
	if _, err := lockTx.Exec(f.ctx, `SELECT id FROM users WHERE id=$1 FOR UPDATE`, opA.UserID); err != nil {
		t.Fatalf("lock opA: %v", err)
	}

	beforeBusy := collectDeliveryDeferredCounts(t, reader)["busy"]
	freshPayload := f.fetchWork(officeToken)
	afterFreshBusy := collectDeliveryDeferredCounts(t, reader)["busy"]
	if err := lockTx.Rollback(f.ctx); err != nil {
		t.Fatalf("release opA lock: %v", err)
	}

	if slices.Contains(entryIDs(freshPayload), entryA) {
		t.Fatalf("contended entryA %s must be deferred, not delivered: %+v", entryA, freshPayload.Entries)
	}
	if !slices.Contains(entryIDs(freshPayload), entryB) {
		t.Fatalf("uncontended entryB %s must proceed in the same fetch: %+v", entryB, freshPayload.Entries)
	}
	if afterFreshBusy-beforeBusy != 1 {
		t.Fatalf("fresh contention busy deferrals = %d, want exactly 1", afterFreshBusy-beforeBusy)
	}
	// Verify entryA remained open (pending for next check-in).
	var completedA *time.Time
	if err := f.harness.ApplicationPool().QueryRow(f.ctx, `SELECT completed_at FROM managed_script_run_requests WHERE id=$1`, entryA).Scan(&completedA); err != nil {
		t.Fatalf("read entryA state: %v", err)
	}
	if completedA != nil {
		t.Fatalf("deferred entryA must remain pending, got completed_at=%v", completedA)
	}

	// Age the cached document past the 1-minute signing window so entryA can
	// join on the next fetch once the lock is released.
	f.ageDocument(officeMac)
	bothPayload := f.fetchWork(officeToken)
	if !slices.Contains(entryIDs(bothPayload), entryA) || !slices.Contains(entryIDs(bothPayload), entryB) {
		t.Fatalf("next check-in after lock release should deliver both %s and %s, got %+v", entryA, entryB, bothPayload.Entries)
	}

	// Cached document fetch (within 1-minute cache window): contend on scriptA's
	// approving assignment row so entryA defers (never released unchecked from
	// cache) and entryB stays delivered in the renewed document.
	lockTx2, err := f.harness.AdminPool().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lockTx2.Rollback(context.Background()) }()
	if _, err := lockTx2.Exec(f.ctx, `SELECT id FROM managed_script_assignments WHERE script_id=$1 AND removed_at IS NULL FOR UPDATE`, scriptA.ID); err != nil {
		t.Fatalf("lock scriptA approval: %v", err)
	}
	beforeCachedBusy := collectDeliveryDeferredCounts(t, reader)["busy"]
	cachedPayload := f.fetchWork(officeToken)
	afterCachedBusy := collectDeliveryDeferredCounts(t, reader)["busy"]
	if err := lockTx2.Rollback(f.ctx); err != nil {
		t.Fatalf("release scriptA approval lock: %v", err)
	}

	if slices.Contains(entryIDs(cachedPayload), entryA) {
		t.Fatalf("cached fetch must not release contended entryA %s unchecked: %+v", entryA, cachedPayload.Entries)
	}
	if !slices.Contains(entryIDs(cachedPayload), entryB) {
		t.Fatalf("cached fetch must keep uncontended entryB %s: %+v", entryB, cachedPayload.Entries)
	}
	if afterCachedBusy-beforeCachedBusy != 1 {
		t.Fatalf("cached contention busy deferrals = %d, want exactly 1", afterCachedBusy-beforeCachedBusy)
	}
}
