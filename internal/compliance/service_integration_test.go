package compliance

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

func TestServiceAcceptCommitsBreachAndReplaysWithoutRepeatingEffects(t *testing.T) {
	t.Parallel()
	harness := startComplianceSchema(t)
	ctx := context.Background()
	authority := seedComplianceAuthority(ctx, t, harness)
	executionID := uuid.NewString()
	raw := containmentReport(t, executionID, "containment-breach", []containmentChange{{
		kind: "formula", identity: "homebrew/core/openssl@3", change: "added", admission: "denied",
	}})
	service := NewService(harness.ApplicationPool(), audit.NewPostgresAppender())

	committed, err := service.Accept(ctx, endpoint.SessionTokenDigest(authority.tokenDigest), raw)
	if err != nil || committed.Status() != "committed" ||
		committed.Receipt().ExecutionID() != executionID ||
		committed.Receipt().ComplianceStatus() != "non-compliant" ||
		committed.Receipt().AcceptedAt().IsZero() {
		t.Fatalf("commit = %#v, %v", committed, err)
	}
	var formatted bytes.Buffer
	if err := json.Indent(&formatted, raw, "", "  "); err != nil {
		t.Fatalf("format replay candidate: %v", err)
	}
	replayed, err := service.Accept(ctx, endpoint.SessionTokenDigest(authority.tokenDigest), formatted.Bytes())
	if err != nil || replayed.Status() != "replayed" || replayed.Receipt() != committed.Receipt() {
		t.Fatalf("replay = %#v, %v", replayed, err)
	}

	var reports, changes, audits, outbox int
	var status, latestExecutionID, latestOutcome string
	var acceptedAt, firstViolationAt, lastViolationAt time.Time
	var auditClosed, outboxClosed bool
	if err := harness.ApplicationPool().QueryRow(ctx, `
		SELECT
		 (SELECT count(*) FROM homebrew_containment_reports),
		 (SELECT count(*) FROM homebrew_containment_unexpected_changes),
		 (SELECT count(*) FROM audit_events WHERE event_type = 'homebrew.containment-violation'),
		 (SELECT count(*) FROM outbox_events),
		 state.status, state.first_violation_at, state.last_violation_at,
		 state.latest_execution_id::text, state.latest_outcome,
		 report.accepted_at,
		 audit_event.data = jsonb_build_object('executionId', $2::text, 'outcome', 'containment-breach'::text),
		 outbox_event.payload = jsonb_build_object('auditEventId', audit_event.id::text)
		FROM device_homebrew_compliance_state AS state
		JOIN homebrew_containment_reports AS report
		  ON (report.device_id, report.execution_id) = (state.device_id, state.latest_execution_id)
		JOIN audit_events AS audit_event
		  ON audit_event.subject_id = state.device_id
		JOIN outbox_events AS outbox_event
		  ON outbox_event.payload->>'auditEventId' = audit_event.id::text
		WHERE state.device_id = $1`, authority.deviceID, executionID).
		Scan(&reports, &changes, &audits, &outbox, &status, &firstViolationAt,
			&lastViolationAt, &latestExecutionID, &latestOutcome, &acceptedAt,
			&auditClosed, &outboxClosed); err != nil {
		t.Fatalf("read containment effects: %v", err)
	}
	if reports != 1 || changes != 1 || audits != 1 || outbox != 1 ||
		status != "non-compliant" || latestExecutionID != executionID ||
		latestOutcome != "containment-breach" || !acceptedAt.Equal(committed.Receipt().AcceptedAt()) ||
		!firstViolationAt.Equal(acceptedAt) || !lastViolationAt.Equal(acceptedAt) ||
		!auditClosed || !outboxClosed {
		t.Fatalf("containment effects reports=%d changes=%d audits=%d outbox=%d status=%q latest=%q/%q times=%s/%s/%s closed=%t/%t", reports, changes, audits, outbox, status, latestExecutionID, latestOutcome, acceptedAt, firstViolationAt, lastViolationAt, auditClosed, outboxClosed)
	}
}

func TestServiceAcceptKeepsViolationStateStickyAfterContainedReport(t *testing.T) {
	t.Parallel()
	for _, violation := range []string{"containment-breach", "containment-unknown"} {
		t.Run(violation, func(t *testing.T) {
			harness := startComplianceSchema(t)
			ctx := context.Background()
			authority := seedComplianceAuthority(ctx, t, harness)
			service := NewService(harness.ApplicationPool(), audit.NewPostgresAppender())

			if result, err := service.Accept(ctx, endpoint.SessionTokenDigest(authority.tokenDigest), containmentReport(t, uuid.NewString(), violation, nil)); err != nil || result.Receipt().ComplianceStatus() != "non-compliant" {
				t.Fatalf("violation accept = %#v, %v", result, err)
			}
			watermark := time.Now().UTC().Add(time.Minute).Truncate(time.Microsecond)
			if _, err := harness.ApplicationPool().Exec(ctx, `
				UPDATE device_homebrew_compliance_state
				SET updated_at = $2
				WHERE device_id = $1`, authority.deviceID, watermark); err != nil {
				t.Fatalf("advance compliance acceptance watermark: %v", err)
			}
			containedExecutionID := uuid.NewString()
			contained, err := service.Accept(ctx, endpoint.SessionTokenDigest(authority.tokenDigest), containmentReport(t, containedExecutionID, "executed-contained", nil))
			if err != nil || contained.Status() != "committed" || contained.Receipt().ComplianceStatus() != "non-compliant" {
				t.Fatalf("contained accept = %#v, %v", contained, err)
			}
			if got := contained.Receipt().Outcome(); got != protocol.HomebrewContainmentOutcomeV1(violation) {
				t.Fatalf("sticky receipt outcome = %q, want prior violating outcome %q", got, violation)
			}
			if !contained.Receipt().AcceptedAt().After(watermark) {
				t.Fatalf("contained acceptance = %s, want after causal watermark %s", contained.Receipt().AcceptedAt(), watermark)
			}

			var status, latestExecutionID, latestOutcome string
			var firstViolationAt, lastViolationAt time.Time
			if err := harness.ApplicationPool().QueryRow(ctx, `
				SELECT status, first_violation_at, last_violation_at,
				       latest_execution_id::text, latest_outcome
				FROM device_homebrew_compliance_state
				WHERE device_id = $1`, authority.deviceID).
				Scan(&status, &firstViolationAt, &lastViolationAt, &latestExecutionID, &latestOutcome); err != nil {
				t.Fatalf("read sticky compliance: %v", err)
			}
			if status != "non-compliant" || latestExecutionID != containedExecutionID ||
				latestOutcome != "executed-contained" || firstViolationAt.IsZero() || lastViolationAt.IsZero() {
				t.Fatalf("sticky compliance = %q %q/%q %s/%s", status, latestExecutionID, latestOutcome, firstViolationAt, lastViolationAt)
			}
		})
	}
}

func TestServiceAcceptReplaysOriginalStickyReceipt(t *testing.T) {
	t.Parallel()
	harness := startComplianceSchema(t)
	ctx := context.Background()
	authority := seedComplianceAuthority(ctx, t, harness)
	service := NewService(harness.ApplicationPool(), audit.NewPostgresAppender())

	if _, err := service.Accept(ctx, endpoint.SessionTokenDigest(authority.tokenDigest), containmentReport(t, uuid.NewString(), "containment-breach", nil)); err != nil {
		t.Fatalf("seed violation: %v", err)
	}
	executionID := uuid.NewString()
	raw := containmentReport(t, executionID, "executed-contained", nil)
	committed, err := service.Accept(ctx, endpoint.SessionTokenDigest(authority.tokenDigest), raw)
	if err != nil || committed.Receipt().ComplianceStatus() != "non-compliant" {
		t.Fatalf("commit = %#v, %v", committed, err)
	}
	replayed, err := service.Accept(ctx, endpoint.SessionTokenDigest(authority.tokenDigest), raw)
	if err != nil || replayed.Status() != "replayed" || replayed.Receipt() != committed.Receipt() {
		t.Fatalf("replay = %#v, %v; want receipt %#v", replayed, err, committed.Receipt())
	}
}

func TestServiceAcceptRejectsExecutionConflictWithoutEffects(t *testing.T) {
	t.Parallel()
	harness := startComplianceSchema(t)
	ctx := context.Background()
	authority := seedComplianceAuthority(ctx, t, harness)
	service := NewService(harness.ApplicationPool(), audit.NewPostgresAppender())
	executionID := uuid.NewString()
	if _, err := service.Accept(ctx, endpoint.SessionTokenDigest(authority.tokenDigest), containmentReport(t, executionID, "executed-contained", nil)); err != nil {
		t.Fatalf("seed report: %v", err)
	}
	if _, err := service.Accept(ctx, endpoint.SessionTokenDigest(authority.tokenDigest), containmentReport(t, executionID, "target-denied", nil)); !errors.Is(err, ErrConflict) {
		t.Fatalf("conflicting report error = %v, want conflict", err)
	}
	assertComplianceEffectCounts(ctx, t, harness, 1, 1)
}

func TestServiceAcceptRejectsUnavailableAuthorityWithoutEffects(t *testing.T) {
	t.Parallel()
	mutations := []struct {
		name   string
		mutate func(context.Context, *testing.T, *testdb.Harness, complianceAuthority)
	}{
		{name: "revoked endpoint", mutate: func(ctx context.Context, t *testing.T, harness *testdb.Harness, authority complianceAuthority) {
			if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE managed_endpoints SET status = 'revoked' WHERE id = $1`, authority.deviceID); err != nil {
				t.Fatalf("revoke endpoint: %v", err)
			}
		}},
		{name: "revoked key", mutate: func(ctx context.Context, t *testing.T, harness *testdb.Harness, authority complianceAuthority) {
			if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE device_keys SET status = 'revoked' WHERE device_id = $1`, authority.deviceID); err != nil {
				t.Fatalf("revoke key: %v", err)
			}
		}},
		{name: "revoked session", mutate: func(ctx context.Context, t *testing.T, harness *testdb.Harness, authority complianceAuthority) {
			if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE device_sessions SET status = 'revoked' WHERE token_digest = $1`, authority.tokenDigest); err != nil {
				t.Fatalf("revoke session: %v", err)
			}
		}},
		{name: "idle expired", mutate: func(ctx context.Context, t *testing.T, harness *testdb.Harness, authority complianceAuthority) {
			if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE device_sessions SET idle_expires_at = clock_timestamp() - interval '1 second' WHERE token_digest = $1`, authority.tokenDigest); err != nil {
				t.Fatalf("expire idle session: %v", err)
			}
		}},
		{name: "absolute expired", mutate: func(ctx context.Context, t *testing.T, harness *testdb.Harness, authority complianceAuthority) {
			// The application role may not move a session's absolute expiry.
			if _, err := harness.MigrationPool().Exec(ctx, `UPDATE device_sessions SET idle_expires_at = clock_timestamp() - interval '2 seconds', absolute_expires_at = clock_timestamp() - interval '1 second' WHERE token_digest = $1`, authority.tokenDigest); err != nil {
				t.Fatalf("expire absolute session: %v", err)
			}
		}},
	}
	for _, mutation := range mutations {
		t.Run(mutation.name, func(t *testing.T) {
			harness := startComplianceSchema(t)
			ctx := context.Background()
			authority := seedComplianceAuthority(ctx, t, harness)
			mutation.mutate(ctx, t, harness, authority)
			service := NewService(harness.ApplicationPool(), audit.NewPostgresAppender())
			if _, err := service.Accept(ctx, endpoint.SessionTokenDigest(authority.tokenDigest), containmentReport(t, uuid.NewString(), "executed-contained", nil)); !errors.Is(err, ErrUnauthorized) {
				t.Fatalf("Accept() error = %v, want unauthorized", err)
			}
			assertComplianceEffectCounts(ctx, t, harness, 0, 0)
		})
	}

	harness := startComplianceSchema(t)
	ctx := context.Background()
	service := NewService(harness.ApplicationPool(), audit.NewPostgresAppender())
	if _, err := service.Accept(ctx, endpoint.SessionTokenDigest([]byte(uuid.NewString())), containmentReport(t, uuid.NewString(), "executed-contained", nil)); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("unknown token error = %v, want unauthorized", err)
	}
	assertComplianceEffectCounts(ctx, t, harness, 0, 0)
}

func TestServiceAcceptRejectsMalformedReportWithoutEffects(t *testing.T) {
	t.Parallel()
	harness := startComplianceSchema(t)
	ctx := context.Background()
	authority := seedComplianceAuthority(ctx, t, harness)
	service := NewService(harness.ApplicationPool(), audit.NewPostgresAppender())
	if _, err := service.Accept(ctx, endpoint.SessionTokenDigest(authority.tokenDigest), []byte(`{"invalid":true}`)); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("malformed report error = %v, want invalid input", err)
	}
	assertComplianceEffectCounts(ctx, t, harness, 0, 0)
}

func TestServiceAcceptConcurrentReplayCommitsOneEffect(t *testing.T) {
	t.Parallel()
	harness := startComplianceSchema(t)
	ctx := context.Background()
	authority := seedComplianceAuthority(ctx, t, harness)
	service := NewService(harness.ApplicationPool(), audit.NewPostgresAppender())
	raw := containmentReport(t, uuid.NewString(), "executed-contained", nil)
	start := make(chan struct{})
	results := make(chan Result, 2)
	errorsCh := make(chan error, 2)
	var wait sync.WaitGroup
	for range 2 {
		wait.Add(1)
		go func() {
			defer wait.Done()
			<-start
			result, err := service.Accept(ctx, endpoint.SessionTokenDigest(authority.tokenDigest), raw)
			results <- result
			errorsCh <- err
		}()
	}
	close(start)
	wait.Wait()
	close(results)
	close(errorsCh)
	for err := range errorsCh {
		if err != nil {
			t.Fatalf("concurrent Accept() error = %v", err)
		}
	}
	var committed, replayed int
	for result := range results {
		switch result.Status() {
		case "committed":
			committed++
		case "replayed":
			replayed++
		default:
			t.Fatalf("concurrent result = %#v", result)
		}
	}
	if committed != 1 || replayed != 1 {
		t.Fatalf("concurrent statuses committed=%d replayed=%d", committed, replayed)
	}
	assertComplianceEffectCounts(ctx, t, harness, 1, 1)
}

func TestServiceAcceptConcurrentViolationAndContainedReportsRemainNonCompliant(t *testing.T) {
	t.Parallel()
	harness := startComplianceSchema(t)
	ctx := context.Background()
	authority := seedComplianceAuthority(ctx, t, harness)
	service := NewService(harness.ApplicationPool(), audit.NewPostgresAppender())
	reports := [][]byte{
		containmentReport(t, uuid.NewString(), "containment-breach", nil),
		containmentReport(t, uuid.NewString(), "executed-contained", nil),
	}
	start := make(chan struct{})
	errorsCh := make(chan error, len(reports))
	var wait sync.WaitGroup
	for _, raw := range reports {
		raw := append([]byte(nil), raw...)
		wait.Add(1)
		go func() {
			defer wait.Done()
			<-start
			result, err := service.Accept(ctx, endpoint.SessionTokenDigest(authority.tokenDigest), raw)
			if err == nil && result.Status() != "committed" {
				err = errors.New("concurrent distinct report was not committed")
			}
			errorsCh <- err
		}()
	}
	close(start)
	wait.Wait()
	close(errorsCh)
	for err := range errorsCh {
		if err != nil {
			t.Fatalf("concurrent Accept() error = %v", err)
		}
	}
	var reportCount, stateCount, auditCount int
	var status string
	var firstViolationAt, lastViolationAt time.Time
	if err := harness.MigrationPool().QueryRow(ctx, `
		SELECT
		 (SELECT count(*) FROM homebrew_containment_reports),
		 (SELECT count(*) FROM device_homebrew_compliance_state),
		 (SELECT count(*) FROM audit_events),
		 state.status, state.first_violation_at, state.last_violation_at
		FROM device_homebrew_compliance_state AS state
		WHERE state.device_id = $1`, authority.deviceID).
		Scan(&reportCount, &stateCount, &auditCount, &status, &firstViolationAt, &lastViolationAt); err != nil {
		t.Fatalf("read concurrent sticky state: %v", err)
	}
	if reportCount != 2 || stateCount != 1 || auditCount != 2 || status != "non-compliant" ||
		firstViolationAt.IsZero() || lastViolationAt.IsZero() {
		t.Fatalf("concurrent sticky state reports=%d states=%d audits=%d status=%q times=%s/%s",
			reportCount, stateCount, auditCount, status, firstViolationAt, lastViolationAt)
	}
}

func TestServiceAcceptRollsBackWhenAuditFails(t *testing.T) {
	t.Parallel()
	harness := startComplianceSchema(t)
	ctx := context.Background()
	authority := seedComplianceAuthority(ctx, t, harness)
	service := NewService(harness.ApplicationPool(), rejectedComplianceAuditAppender{})
	if _, err := service.Accept(ctx, endpoint.SessionTokenDigest(authority.tokenDigest), containmentReport(t, uuid.NewString(), "executed-contained", nil)); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("audit failure error = %v, want unavailable", err)
	}
	assertComplianceEffectCounts(ctx, t, harness, 0, 0)
}

type rejectedComplianceAuditAppender struct{}

func (rejectedComplianceAuditAppender) Append(context.Context, audit.Transaction, audit.Entry) error {
	return errors.New("audit unavailable")
}

func assertComplianceEffectCounts(ctx context.Context, t *testing.T, harness *testdb.Harness, wantReports, wantAudits int) {
	t.Helper()
	var reports, states, audits, outbox int
	if err := harness.MigrationPool().QueryRow(ctx, `
		SELECT
		 (SELECT count(*) FROM homebrew_containment_reports),
		 (SELECT count(*) FROM device_homebrew_compliance_state),
		 (SELECT count(*) FROM audit_events),
		 (SELECT count(*) FROM outbox_events)`).Scan(&reports, &states, &audits, &outbox); err != nil {
		t.Fatalf("read compliance effects: %v", err)
	}
	if reports != wantReports || states != wantReports || audits != wantAudits || outbox != wantAudits {
		t.Fatalf("effects reports=%d states=%d audits=%d outbox=%d; want reports/states=%d audit/outbox=%d", reports, states, audits, outbox, wantReports, wantAudits)
	}
}

type complianceAuthority struct {
	deviceID    string
	tokenDigest []byte
}

func seedComplianceAuthority(ctx context.Context, t *testing.T, harness *testdb.Harness) complianceAuthority {
	t.Helper()
	deviceID, keyID, challengeID, sessionID := uuid.NewString(), uuid.NewString(), uuid.NewString(), uuid.NewString()
	tokenDigest := []byte(uuid.NewString())
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO managed_endpoints (id, name, endpoint_update_variant, status, enrollment_approving_owner_user_id, created_at, platform, homebrew_prefix)
		VALUES ($1::uuid, 'Compliance service endpoint ' || $1::uuid::text, 'test', 'active', gen_random_uuid(), clock_timestamp(), 'macos', '/opt/homebrew')`, deviceID); err != nil {
		t.Fatalf("seed compliance endpoint: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO device_keys (id, device_id, generation, public_key, status, created_at)
		VALUES ($1, $2, 1, $3, 'active', clock_timestamp())`, keyID, deviceID, []byte("compliance-public-key")); err != nil {
		t.Fatalf("seed compliance key: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO device_authentication_challenges (
			id, device_id, key_id, challenge_digest, body_digest, purpose, status,
			issued_at, expires_at, consumed_at
		) VALUES ($1, $2, $3, $4, $5, 'device-session', 'consumed',
			clock_timestamp(), clock_timestamp() + interval '1 hour', clock_timestamp())`,
		challengeID, deviceID, keyID, []byte("compliance-challenge"), []byte("compliance-body")); err != nil {
		t.Fatalf("seed compliance challenge: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO device_sessions (
			id, device_id, key_id, authentication_challenge_id, token_digest, status,
			created_at, last_seen_at, idle_expires_at, absolute_expires_at
		) VALUES ($1, $2, $3, $4, $5, 'active', clock_timestamp(), clock_timestamp(),
			clock_timestamp() + interval '1 hour', clock_timestamp() + interval '2 hours')`,
		sessionID, deviceID, keyID, challengeID, tokenDigest); err != nil {
		t.Fatalf("seed compliance session: %v", err)
	}
	return complianceAuthority{deviceID: deviceID, tokenDigest: tokenDigest}
}

type containmentChange struct {
	kind      string
	identity  string
	change    string
	admission string
}

func containmentReport(t *testing.T, executionID, outcome string, changes []containmentChange) []byte {
	t.Helper()
	if outcome == "containment-breach" && len(changes) == 0 {
		changes = []containmentChange{{
			kind: "formula", identity: "homebrew/core/openssl@3", change: "added", admission: "denied",
		}}
	}
	digestText := func(label string) string {
		digest := sha256.Sum256([]byte(label))
		return base64.RawURLEncoding.EncodeToString(digest[:])
	}
	encodedChanges := make([]map[string]any, 0, len(changes))
	for _, change := range changes {
		encodedChanges = append(encodedChanges, map[string]any{
			"reference": map[string]any{"kind": change.kind, "identity": change.identity},
			"change":    change.change, "admission": change.admission,
		})
	}
	var postStateDigest any = digestText("post")
	switch outcome {
	case "policy-unavailable-or-corrupt", "target-denied", "prediction-unavailable-or-ambiguous",
		"predicted-member-denied", "pre-state-changed", "containment-unknown":
		postStateDigest = nil
	}
	value := map[string]any{
		"schemaId":                    "urn:brewmdm:protocol:homebrew-containment-report:v1",
		"protocolVersion":             1,
		"executionId":                 executionID,
		"operation":                   "install",
		"target":                      map[string]any{"kind": "formula", "identity": "homebrew/core/git"},
		"effectiveRevision":           1,
		"authenticatedEnvelopeDigest": digestText("envelope"),
		"planDigest":                  digestText("plan"),
		"preStateDigest":              digestText("pre"),
		"postStateDigest":             postStateDigest,
		"outcome":                     outcome,
		"unexpectedChanges":           encodedChanges,
	}
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("encode containment report: %v", err)
	}
	return raw
}
