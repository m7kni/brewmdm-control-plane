package oidc

import (
	"context"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/access"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

func changePreset(ctx context.Context, pool *pgxpool.Pool, lifecycle *access.Service, session auth.Session, user string, role authz.Role) error {
	var current access.AssignmentProjection
	err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		var err error
		current, err = access.ReadAssignments(ctx, tx, user)
		return err
	})
	if err != nil {
		return err
	}
	return replacePreset(ctx, lifecycle, session, user, role, current.Version)
}

func replacePreset(ctx context.Context, lifecycle *access.Service, session auth.Session, user string, role authz.Role, version string) error {
	_, err := lifecycle.SetAssignments(ctx, session, user, access.AssignmentSet{
		ExpectedVersion: version,
		Assignments:     []access.RoleChoice{{Role: role, Scope: access.Scope{Kind: "fleet"}}},
	})
	return err
}
