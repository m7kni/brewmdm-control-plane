package obs_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

func TestTransactionFailureCorrelatesOnlyServerRequestID(t *testing.T) {
	var output bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&output, nil))
	ctx := obs.WithLogger(obs.WithRequestID(context.Background(), "server-request-123"), logger)
	if !obs.RecordTransactionFailure(ctx, obs.TransactionDomainApplication, obs.TransactionAcquire) {
		t.Fatal("transaction failure not recorded")
	}
	var record map[string]any
	if err := json.Unmarshal(output.Bytes(), &record); err != nil {
		t.Fatal(err)
	}
	if record["http.request.id"] != "server-request-123" {
		t.Fatalf("transaction event request ID = %v", record["http.request.id"])
	}
	output.Reset()
	if !obs.RecordTransactionFailure(obs.WithLogger(context.Background(), logger), obs.TransactionDomainOutbox, obs.TransactionCommit) {
		t.Fatal("background transaction failure not recorded")
	}
	if strings.Contains(output.String(), "http.request.id") {
		t.Fatalf("background event invented request ID: %s", output.String())
	}
}

func TestClosedEventsRejectInvalidValues(t *testing.T) {
	var output bytes.Buffer
	ctx := obs.WithLogger(context.Background(), slog.New(slog.NewJSONHandler(&output, &slog.HandlerOptions{Level: slog.LevelDebug})))
	if obs.RecordAuthorizationDecision(ctx, authz.Capability("attacker"), obs.DecisionAllowed) || obs.RecordTransactionFailure(ctx, obs.TransactionDomain("attacker"), obs.TransactionOperation) || obs.RecordTransactionFailure(ctx, obs.TransactionDomainOutbox, obs.TransactionPhase("panic")) || obs.RecordEndpointUpdateResolveRetry(ctx, obs.EndpointUpdateResolveRetryCause("unknown"), false) || obs.RecordWorkerTick(ctx, obs.WorkerDomain("unknown"), obs.WorkerIdle) || obs.RecordRequestStarted(ctx, obs.Method("ATTACKER-METHOD")) {
		t.Fatal("invalid closed event value was accepted")
	}
	if output.Len() != 0 {
		t.Fatalf("invalid values emitted %s", output.String())
	}
}

func TestEndpointUpdateResolveRetryClassificationIsVisibleAndClosed(t *testing.T) {
	var output bytes.Buffer
	ctx := obs.WithLogger(context.Background(), slog.New(slog.NewJSONHandler(&output, &slog.HandlerOptions{Level: slog.LevelDebug})))
	if !obs.RecordEndpointUpdateResolveRetry(ctx, obs.EndpointUpdateResolveRetrySerialization, true) {
		t.Fatal("serialization exhaustion was not recorded")
	}
	var record map[string]any
	if err := json.Unmarshal(output.Bytes(), &record); err != nil {
		t.Fatalf("decode %q: %v", output.String(), err)
	}
	if record["level"] != "ERROR" || record["event.kind"] != string(obs.EventEndpointUpdateResolveRetry) || record["error.type"] != "serialization" || record["error.stage"] != "transaction" || record["db.sqlstate"] != "40001" || record["endpoint_update.resolve.retry.exhausted"] != true {
		t.Fatalf("retry exhaustion record = %#v", record)
	}
}

// TestAuthorizationRefusalIsVisibleAtTheDefaultThreshold pins the deliberate
// split: a refusal must survive the default BREWMDM_LOG_LEVEL of info, while an
// allowed decision stays at debug because it fires on every authorized request.
func TestAuthorizationRefusalIsVisibleAtTheDefaultThreshold(t *testing.T) {
	for decision, wantLevel := range map[obs.Decision]string{
		obs.DecisionDenied:  "WARN",
		obs.DecisionAllowed: "DEBUG",
	} {
		var output bytes.Buffer
		ctx := obs.WithLogger(context.Background(), slog.New(slog.NewJSONHandler(&output, &slog.HandlerOptions{Level: slog.LevelDebug})))
		if !obs.RecordAuthorizationDecision(ctx, authz.GovernanceRead, decision) {
			t.Fatalf("RecordAuthorizationDecision(%q) was refused", decision)
		}
		var record map[string]any
		if err := json.Unmarshal(output.Bytes(), &record); err != nil {
			t.Fatalf("decode %q: %v", output.String(), err)
		}
		if record["level"] != wantLevel || record["authorization.decision"] != string(decision) {
			t.Errorf("decision %q recorded at %v, want %s", decision, record["level"], wantLevel)
		}
	}

	// The same refusal at the production default threshold, to prove the record
	// is not merely present but actually reaches an info-level handler.
	var atInfo bytes.Buffer
	ctx := obs.WithLogger(context.Background(), slog.New(slog.NewJSONHandler(&atInfo, &slog.HandlerOptions{Level: slog.LevelInfo})))
	if !obs.RecordAuthorizationDecision(ctx, authz.GovernanceRead, obs.DecisionDenied) || atInfo.Len() == 0 {
		t.Fatalf("refusal at the info threshold emitted %q", atInfo.String())
	}
	atInfo.Reset()
	if !obs.RecordAuthorizationDecision(ctx, authz.GovernanceRead, obs.DecisionAllowed) || atInfo.Len() != 0 {
		t.Fatalf("allowed decision at the info threshold emitted %q, want it filtered out", atInfo.String())
	}
}

func TestClosedEventsUseDebugAndSafeVocabulary(t *testing.T) {
	var output bytes.Buffer
	ctx := obs.WithLogger(context.Background(), slog.New(slog.NewJSONHandler(&output, &slog.HandlerOptions{Level: slog.LevelDebug})))
	if !obs.RecordAuthorizationDecision(ctx, authz.GovernanceRead, obs.DecisionAllowed) || !obs.RecordTransactionFailure(ctx, obs.TransactionDomainOutbox, obs.TransactionCommit) || !obs.RecordWorkerTick(ctx, obs.WorkerOutbox, obs.WorkerIdle) {
		t.Fatal("valid closed events were not recorded")
	}
	for _, want := range []string{"authorization.decided", "governance.read", "store.transaction.failed", "commit", "worker.tick", "outbox"} {
		if !strings.Contains(output.String(), want) {
			t.Fatalf("missing %q in %s", want, output.String())
		}
	}
	scanner := bufio.NewScanner(&output)
	wantRecords := []map[string]string{
		{"msg": "brewmdm.authorization.decided", "event.kind": string(obs.EventAuthorization), "authorization.capability": string(authz.GovernanceRead), "authorization.decision": string(obs.DecisionAllowed)},
		{"msg": "brewmdm.store.transaction.failed", "event.kind": string(obs.EventTransactionFailed), "store.transaction.domain": string(obs.TransactionDomainOutbox), "store.transaction.phase": string(obs.TransactionCommit)},
		{"msg": "brewmdm.worker.tick", "event.kind": string(obs.EventWorkerTick), "worker.domain": string(obs.WorkerOutbox), "worker.outcome": string(obs.WorkerIdle)},
	}
	for recordIndex, want := range wantRecords {
		if !scanner.Scan() {
			t.Fatalf("missing record %d in %s", recordIndex, output.String())
		}
		var got map[string]any
		if err := json.Unmarshal(scanner.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		for key, value := range want {
			if got[key] != value {
				t.Fatalf("record %d field %q=%v, want %q", recordIndex, key, got[key], value)
			}
		}
	}
}

func TestReadUnavailableIsClosedAndCancellationStaysQuiet(t *testing.T) {
	var output bytes.Buffer
	ctx := obs.WithLogger(context.Background(), slog.New(slog.NewJSONHandler(&output, &slog.HandlerOptions{Level: slog.LevelDebug})))
	if obs.RecordReadUnavailable(ctx, obs.ReadSurface("other"), obs.ReadStageAdmission, obs.ReadCauseBusy, "none") ||
		obs.RecordReadUnavailable(ctx, obs.ReadSurfaceAuditTimeline, obs.ReadStage("sql"), obs.ReadCauseBusy, "none") ||
		obs.RecordReadUnavailable(ctx, obs.ReadSurfaceAuditTimeline, obs.ReadStagePage, obs.ReadUnavailableCause("relation missing"), "none") ||
		obs.RecordReadUnavailable(ctx, obs.ReadSurfaceAuditTimeline, obs.ReadStagePage, obs.ReadCauseDatabase, "42p01") ||
		obs.RecordReadUnavailable(ctx, obs.ReadSurfaceAuditTimeline, obs.ReadStagePage, obs.ReadCauseDatabase, "") {
		t.Fatal("open read-unavailable value was accepted")
	}
	if output.Len() != 0 {
		t.Fatalf("invalid values emitted %s", output.String())
	}
	for cause, wantLevel := range map[obs.ReadUnavailableCause]string{obs.ReadCauseStatementTimeout: "WARN", obs.ReadCauseCancelled: "DEBUG"} {
		output.Reset()
		if !obs.RecordReadUnavailable(ctx, obs.ReadSurfaceAuditTimeline, obs.ReadStagePage, cause, "57014") {
			t.Fatalf("%s was not recorded", cause)
		}
		var record map[string]any
		if err := json.Unmarshal(output.Bytes(), &record); err != nil {
			t.Fatalf("decode %q: %v", output.String(), err)
		}
		if record["level"] != wantLevel || record["event.kind"] != string(obs.EventReadUnavailable) || record["read.surface"] != "audit-timeline" || record["error.stage"] != "page" || record["error.type"] != string(cause) || record["db.sqlstate"] != "57014" {
			t.Fatalf("%s record = %#v", cause, record)
		}
	}
}
