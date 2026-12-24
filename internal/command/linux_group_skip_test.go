package command

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// A group holding a Linux device carries on for the other devices and says why
// the Linux one was left out. A group of Linux devices alone has nothing to run.
func TestGroupOperationSkipsItsLinuxDevices(t *testing.T) {
	harness := startOperationSchema(t)
	ctx := context.Background()
	ownerID, sessionID := seedOperationOwner(ctx, t, harness)
	mac := seedOperationEndpoint(ctx, t, harness, ownerID)
	linux := seedOperationEndpoint(ctx, t, harness, ownerID)
	seedOperationEffectivePolicy(ctx, t, harness, mac.endpointID, 1)
	macID, linuxID := mac.endpointID, linux.endpointID
	if _, err := harness.MigrationPool().Exec(ctx, `UPDATE managed_endpoints SET platform='linux', homebrew_prefix='/home/linuxbrew/.linuxbrew' WHERE id=$1`, linuxID); err != nil {
		t.Fatal(err)
	}
	groupID, digest := uuid.NewString(), digestBytes("linux-group-membership")
	err := pgx.BeginFunc(ctx, harness.ApplicationPool(), func(tx pgx.Tx) error {
		for _, statement := range []struct {
			sql  string
			args []any
		}{
			{`INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at) VALUES($1,'Mixed group',0,$2,clock_timestamp(),clock_timestamp())`, []any{groupID, ownerID}},
			{`INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at) VALUES($1,1,'Mixed group',$2,$3,clock_timestamp())`, []any{groupID, digest, ownerID}},
			{`INSERT INTO device_group_membership_spans(group_id,added_revision,endpoint_id) VALUES($1,1,$2),($1,1,$3)`, []any{groupID, macID, linuxID}},
			{`UPDATE device_groups SET current_revision=1 WHERE id=$1`, []any{groupID}},
		} {
			if _, err := tx.Exec(ctx, statement.sql, statement.args...); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	resolve := func(members ...string) TargetSelectionResolver {
		return func(context.Context, pgx.Tx) ([]string, *GroupProvenance, error) {
			return members, &GroupProvenance{GroupID: groupID, Revision: 1, Name: "Mixed group", MembershipDigest: encodeDigest(digest)}, nil
		}
	}
	service := NewStore(harness.ApplicationPool())
	created, err := service.CreateResolved(ctx, operationCreateInput(ownerID, sessionID, nil, "linux-group"), resolve(macID, linuxID))
	if err != nil {
		t.Fatalf("CreateResolved() error = %v", err)
	}
	if len(created.Targets) != 1 {
		t.Fatalf("targets = %#v, want only the Mac", created.Targets)
	}
	view, err := service.Read(ctx, ReadInput{OwnerUserID: ownerID, SessionID: sessionID, OperationID: created.Request.OperationID, PageItems: 10})
	if err != nil {
		t.Fatalf("Read() error = %v", err)
	}
	want := `"skippedTargets":[{"endpointId":"` + linuxID + `","reason":"platform-unsupported"}]`
	for name, provenance := range map[string]*GroupProvenance{"create": created.Group, "read": view.Group} {
		encoded, err := json.Marshal(provenance)
		if err != nil || !strings.Contains(string(encoded), want) {
			t.Fatalf("%s group = %s (%v), want the skipped Linux device", name, encoded, err)
		}
	}
	if _, err := service.CreateResolved(ctx, operationCreateInput(ownerID, sessionID, nil, "linux-only-group"), resolve(linuxID)); err == nil {
		t.Fatal("a group of Linux devices alone created an operation")
	}
}
