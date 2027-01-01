package schema_test

import (
	"testing"

	"github.com/google/uuid"
)

func TestEmergencyAcknowledgementMigration338Extends337(t *testing.T) {
	h := startEmptyParallel(t)
	ctx := t.Context()
	current, err := cachedSchemaSource()
	if err != nil {
		t.Fatal(err)
	}
	index := -1
	for i, step := range current.Steps {
		if step.ID == "338" {
			index = i
			break
		}
	}
	if index < 1 || current.Steps[index-1].ID != "337" {
		t.Fatal("338 must extend immutable migration 337")
	}
	prior := fpSnapshotSource(t, current, index)
	target := current
	if index+1 < len(current.Steps) {
		target = fpSnapshotSource(t, current, index+1)
	}
	if prior.HexDigest() != current.Steps[index].FromDigest || target.HexDigest() != current.Steps[index].ToDigest {
		t.Fatal("migration 338 does not bind the exact 337 and 338 schemas")
	}
	fpApply(ctx, t, h, prior)
	event, owner := uuid.New(), uuid.New()
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO audit_events(id,event_type,actor_user_id,subject_id,occurred_at,data)
		VALUES ($1,'oidc.emergency.signed-in',$2,$2,clock_timestamp(),'{"generation":1}')`, event, owner); err != nil {
		t.Fatal(err)
	}
	fpApply(ctx, t, h, target)
	const acknowledgement = `INSERT INTO audit_events(event_type,actor_user_id,subject_id,occurred_at,data)
		VALUES ('oidc.emergency.acknowledged',$1,$2,clock_timestamp(),$3::jsonb)`
	if _, err := h.ApplicationPool().Exec(ctx, acknowledgement, nil, event, `{}`); err == nil {
		t.Fatal("acknowledgement admitted without an actor")
	}
	if _, err := h.ApplicationPool().Exec(ctx, acknowledgement, owner, event, `{"new":"fact"}`); err == nil {
		t.Fatal("acknowledgement admitted extra event content")
	}
	if _, err := h.ApplicationPool().Exec(ctx, acknowledgement, owner, event, `{}`); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, acknowledgement, owner, event, `{}`); err == nil {
		t.Fatal("duplicate acknowledgement admitted")
	}
	var kept bool
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT EXISTS (
		SELECT FROM audit_events WHERE id=$1 AND event_type='oidc.emergency.signed-in')`, event).Scan(&kept); err != nil || !kept {
		t.Fatalf("previous emergency event still present = %v, %v", kept, err)
	}
}
