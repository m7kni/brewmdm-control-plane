package scim

import (
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

func TestRotateBearerRefusesCredentialsAtTheService(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	h := scimHarness(t)
	person, _, _ := seedSCIMIdentity(ctx, t, h)
	owner := seedSCIMOwnerSession(ctx, t, h, person, true)
	if _, err := h.MigrationPool().Exec(ctx, `UPDATE sessions SET fresh_at=clock_timestamp() WHERE id=$1`, owner.ID); err != nil {
		t.Fatal(err)
	}
	service, err := NewService(h.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	bearer, err := service.RotateBearer(ctx, owner)
	if err != nil {
		t.Fatal(err)
	}
	original, ok := service.VerifyBearer(ctx, bearer)
	if !ok {
		t.Fatal("the Owner's bearer did not authenticate")
	}

	// Also try both grants with valid Owner session fields. An absent
	// session ID alone rejects a credential before the grant check.
	agent, reader := owner, owner
	agent.AgentGrant = &auth.AgentGrant{TokenID: uuid.New(), UseID: uuid.New(), Capability: authz.IdentityManage}
	reader.ReadGrant = &auth.ReadGrant{TokenID: uuid.New(), UseID: uuid.New(), Scope: authz.FleetReadScope, Capability: authz.FleetRead}
	for name, caller := range map[string]auth.Session{
		"agent":                {UserID: owner.UserID, AgentGrant: agent.AgentGrant},
		"read":                 {UserID: owner.UserID, ReadGrant: reader.ReadGrant},
		"agent with a session": agent,
		"read with a session":  reader,
	} {
		t.Run(name, func(t *testing.T) {
			replacement, err := service.RotateBearer(ctx, caller)
			if !errors.Is(err, ErrInvalidRequest) || replacement != "" {
				t.Fatalf("want invalid request without a replacement, got %v, issued=%t", err, replacement != "")
			}
			if active, ok := service.VerifyBearer(ctx, bearer); !ok || active.CredentialID != original.CredentialID {
				t.Fatal("refusal displaced the Owner's bearer")
			}
		})
	}
}
