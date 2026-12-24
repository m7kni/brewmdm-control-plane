package endpointsecret

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/google/uuid"

	"github.com/m7kni/brewmdm-control-plane/internal/targetplatform"
)

// A Linux device takes no endpoint secret, so naming one is refused when the
// secret is saved and nothing is written.
func TestSetRefusesALinuxDeviceTarget(t *testing.T) {
	harness, service, session, _, _ := endpointSecretFixture(t)
	ctx := context.Background()
	linux := uuid.New()
	if _, err := harness.MigrationPool().Exec(ctx, `INSERT INTO managed_endpoints (id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,platform,homebrew_prefix) VALUES ($1,'Synthetic Linux','test','active',$2,clock_timestamp(),'linux','/home/linuxbrew/.linuxbrew')`, linux, session.UserID); err != nil {
		t.Fatalf("seed Linux device: %v", err)
	}
	_, err := service.Set(ctx, session, SetInput{DisplayName: "Linux credential", EnvironmentVariableName: "BREWMDM_TEST_LINUX", Value: "BREWMDM_SYNTHETIC_LINUX_VALUE", Targets: Target{EndpointIDs: []string{linux.String()}}})
	if !errors.Is(err, targetplatform.ErrLinux) || !errors.Is(err, ErrConflict) {
		t.Fatalf("Set on a Linux device = %v, want the Linux refusal", err)
	}
	var saved int
	if err := harness.MigrationPool().QueryRow(ctx, `SELECT count(*) FROM endpoint_secrets WHERE environment_variable_name='BREWMDM_TEST_LINUX'`).Scan(&saved); err != nil || saved != 0 {
		t.Fatalf("saved secrets = %d, %v, want none", saved, err)
	}
}

// A Linux member of a target group receives no secret, and the secret's view
// says so.
func TestViewNamesTheLinuxMembersOfATargetGroup(t *testing.T) {
	harness, service, session, endpointID, _ := endpointSecretFixture(t)
	ctx := context.Background()
	linux, group := uuid.New(), uuid.New()
	tx, err := harness.MigrationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO managed_endpoints (id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,platform,homebrew_prefix) VALUES ($1,'Synthetic Linux','test','active',$2,clock_timestamp(),'linux','/home/linuxbrew/.linuxbrew')`, []any{linux, session.UserID}},
		{`INSERT INTO device_groups (id,name,current_revision,created_by_user_id,created_at,updated_at) VALUES ($1,'Synthetic mixed group',1,$2,clock_timestamp(),clock_timestamp())`, []any{group, session.UserID}},
		{`INSERT INTO device_group_revisions (group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at) VALUES ($1,1,'Synthetic mixed group',decode(repeat('45',32),'hex'),$2,clock_timestamp())`, []any{group, session.UserID}},
		{`INSERT INTO device_group_membership_spans (group_id,added_revision,endpoint_id) VALUES ($1,1,$2),($1,1,$3)`, []any{group, endpointID, linux}},
	} {
		if _, err := tx.Exec(ctx, statement.sql, statement.args...); err != nil {
			t.Fatalf("seed mixed group: %v", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("commit mixed group: %v", err)
	}
	view, err := service.Set(ctx, session, SetInput{DisplayName: "Mixed group credential", EnvironmentVariableName: "BREWMDM_TEST_MIXED", Value: "BREWMDM_SYNTHETIC_MIXED_VALUE", Targets: Target{GroupIDs: []string{group.String()}}})
	if err != nil {
		t.Fatalf("Set() error = %v", err)
	}
	encoded, err := json.Marshal(view)
	if err != nil {
		t.Fatal(err)
	}
	var wire struct {
		Skipped []targetplatform.Skipped `json:"skippedTargets"`
	}
	if err := json.Unmarshal(encoded, &wire); err != nil {
		t.Fatal(err)
	}
	want := targetplatform.Skipped{EndpointID: linux.String(), Reason: targetplatform.SkipReasonPlatform}
	if len(wire.Skipped) != 1 || wire.Skipped[0] != want {
		t.Fatalf("skippedTargets = %+v, want %+v", wire.Skipped, want)
	}
}
