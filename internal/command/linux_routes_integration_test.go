package command

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/command/commandtest"
	"github.com/m7kni/brewmdm-control-plane/internal/targetplatform"
)

// Each automatic route must refuse the same endpoint that a direct request can reach.
func TestLinuxFormulaDirectOnly(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f := newCeilingFixture(ctx, t)
	binding := f.binding(ctx, t)
	commandtest.LinuxExecutor(t, f.harness, binding.EndpointID, binding.SessionID, ceilingCurl)
	request := func(key string) CreateInput {
		in := operationCreateInput(f.ownerID, f.sessionID, []string{binding.EndpointID}, key)
		in.Operation, in.Target.Identity = ceilingUpgrade, ceilingCurl
		return in
	}
	check := func(t *testing.T, err error) {
		t.Helper()
		if !errors.Is(err, ErrConflict) || !errors.Is(err, targetplatform.ErrLinux) {
			t.Fatalf("automatic Linux operation: got %v, want Linux conflict", err)
		}
	}
	t.Run("resolved", func(t *testing.T) {
		_, err := f.service.CreateResolved(ctx, request("group"), func(context.Context, pgx.Tx) ([]string, *GroupProvenance, error) {
			return []string{binding.EndpointID}, nil, nil
		})
		check(t, err)
	})
	t.Run("revalidated", func(t *testing.T) {
		_, err := f.service.CreateRevalidated(ctx, request("evidence"), func(context.Context, pgx.Tx, RevalidationCoordinates) error {
			t.Error("Linux target reached the automatic revalidator")
			return nil
		})
		check(t, err)
	})
	t.Run("materialized", func(t *testing.T) {
		tx, err := f.harness.ApplicationPool().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		in := request("automatic")
		_, err = f.service.MaterializeAuthorizedInTx(ctx, tx, time.Now(), MaterializeInput{CreatorUserID: in.OwnerUserID, IdempotencyDigest: in.IdempotencyDigest, RequestFingerprint: in.RequestFingerprint, Operation: in.Operation, Target: in.Target, TargetEndpointIDs: in.TargetEndpointIDs})
		check(t, err)
	})
	if _, err := f.service.Create(ctx, request("person")); err != nil {
		t.Fatalf("direct operation on the same endpoint: %v", err)
	}
}

func TestLinuxFormulaDirectAgentIsAudited(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f := newCeilingFixture(ctx, t)
	binding := f.binding(ctx, t)
	commandtest.LinuxExecutor(t, f.harness, binding.EndpointID, binding.SessionID, ceilingCurl)
	token, use := uuid.New(), uuid.New()
	f.exec(ctx, t, `INSERT INTO api_tokens(id,name,token_digest,created_by_user_id,created_at,expires_at)
 VALUES($1,'formula operations',sha256('fixture'),$2,now(),now()+interval '1 hour')`, token, f.ownerID)
	f.exec(ctx, t, `INSERT INTO api_token_scopes(token_id,scope) VALUES($1,'agent:operations')`, token)
	f.exec(ctx, t, `INSERT INTO api_token_audit_events(id,operation,actor_kind,actor_user_id,actor_token_id,subject_token_id,scopes,request_operation,occurred_at)
 VALUES($1,'use','api-token',$2,$3,$3,ARRAY['agent:operations'],'POST /api/v1/operations',now())`, use, f.ownerID, token)
	actor := auth.Session{UserID: f.ownerID, AgentGrant: &auth.AgentGrant{TokenID: token, UseID: use, Capability: authz.OperationsCreate}}
	ctx = auth.WithAdmittedAgent(ctx, actor)
	in := operationCreateInput(f.ownerID, "", []string{binding.EndpointID}, "agent-direct")
	in.Agent, in.Operation, in.Target.Identity = &actor, ceilingUpgrade, ceilingCurl
	created, err := f.service.Create(ctx, in)
	if err != nil {
		t.Fatal(err)
	}
	if replay, err := f.service.Create(ctx, in); err != nil || !replay.Replayed || replay.Request.OperationID != created.Request.OperationID {
		t.Fatalf("agent replay: %v", err)
	}
	var effects int
	if err := f.harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM api_agent_resource_effects e JOIN audit_events a ON a.subject_id=e.resource_id
 WHERE e.use_event_id=$1 AND e.resource_id=$2 AND a.event_type='operation.created' AND a.actor_user_id=$3`, use, created.Request.OperationID, f.ownerID).Scan(&effects); err != nil || effects != 1 {
		t.Fatalf("agent effects and creation audits = %d: %v", effects, err)
	}
	f.exec(ctx, t, `DELETE FROM api_token_scopes WHERE token_id=$1`, token)
	if _, err := f.service.NextOffer(t.Context(), binding); !errors.Is(err, ErrNotFound) {
		t.Fatalf("offer after credential scope ended: %v", err)
	}
	var closed bool
	if err := f.harness.AdminPool().QueryRow(ctx, `SELECT agent_use_id=$1 AND terminal_disposition='requester-ended' FROM operation_targets WHERE operation_id=$2`, use, created.Request.OperationID).Scan(&closed); err != nil || !closed {
		t.Fatalf("package credential closure: %v %v", closed, err)
	}
}

func TestLinuxFormulaCeilingAtCreationAndStart(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f := newCeilingFixture(ctx, t)
	f.policy(ctx, t, formulaCeiling(ceilingCurl, "8.5"))
	binding := f.binding(ctx, t)
	commandtest.LinuxExecutor(t, f.harness, binding.EndpointID, binding.SessionID, ceilingCurl)
	created, err := f.create(ctx, ceilingUpgrade, "formula", ceilingCurl)
	if err != nil {
		t.Fatal(err)
	}
	offer, journal := f.acknowledged(ctx, t, binding)
	f.pkg(ctx, t, "formula", "homebrew/core", "curl", `{"installed":[{"version":"8.0"}],"outdated":true,"currentVersion":"8.6"}`)
	if _, err := f.create(ctx, ceilingUpgrade, "formula", ceilingCurl); !errors.Is(err, ErrVersionCeiling) {
		t.Errorf("new request: want version ceiling, got %v", err)
	}
	if _, err := f.service.Start(ctx, binding, operationStart(offer, journal, offer.PolicyIdentity, "linux-ceiling")); !errors.Is(err, ErrConflict) {
		t.Fatalf("start = %v", err)
	}
	if state, why := f.target(ctx, t, created.Request.OperationID); state != "failed" || why != "policy-changed" {
		t.Errorf("held target = %s/%s", state, why)
	}
}
