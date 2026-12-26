package oidc

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/access"
	"github.com/m7kni/brewmdm-control-plane/internal/accessread"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

func fleetPreassignment(t *testing.T, subject, email string, role authz.Role, custom string) access.PreassignRequest {
	t.Helper()
	body := map[string]any{"scope": map[string]string{"kind": "fleet"}}
	if email != "" {
		body["email"] = email
	} else {
		body["subject"] = subject
	}
	if custom != "" {
		body["customRoleId"] = custom
	} else {
		body["role"] = role
	}
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	var request access.PreassignRequest
	if err := json.Unmarshal(raw, &request); err != nil {
		t.Fatal(err)
	}
	return request
}

func changePreset(ctx context.Context, pool *pgxpool.Pool, lifecycle *access.Service, session auth.Session, user string, role authz.Role) error {
	page, err := accessread.NewService(pool, 20).ListUsersForConsole(ctx, session, accessread.UserQuery{Search: user})
	if err != nil {
		return err
	}
	if len(page.Items) != 1 || page.Items[0].ID != user {
		return errors.New("assignment subject missing from People")
	}
	return replacePreset(ctx, lifecycle, session, user, role, page.Items[0].Version)
}

func replacePreset(ctx context.Context, lifecycle *access.Service, session auth.Session, user string, role authz.Role, version string) error {
	raw, err := json.Marshal(map[string]any{"expectedVersion": version, "assignments": []any{map[string]any{"role": role, "scope": map[string]string{"kind": "fleet"}}}})
	if err != nil {
		return err
	}
	var request access.AssignmentSet
	if err := json.Unmarshal(raw, &request); err != nil {
		return err
	}
	return lifecycle.SetAssignments(ctx, session, user, request)
}
