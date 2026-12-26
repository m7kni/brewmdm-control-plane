package codeownership

import (
	"context"
	"errors"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

type Service struct {
	pool        *pgxpool.Pool
	reasonBytes uint64
}

func NewService(pool *pgxpool.Pool) *Service {
	limits, err := adminapi.FleetConfigLimitsV1()
	if err != nil {
		return &Service{}
	}
	return &Service{pool: pool, reasonBytes: limits.GeneralStringUTF8Bytes}
}

type SuspendInput struct{ UserID, SessionID, Class, ResourceID, Reason string }

// Suspend commits an immutable reason/actor/session/receipt audit row before
// changing ownership in the same transaction. There is deliberately no resume
// operation; only RecordApplyTx can return a resource to code-owned.
func (s *Service) Suspend(ctx context.Context, input SuspendInput) (*Metadata, error) {
	if s == nil || s.pool == nil || s.reasonBytes == 0 || ctx == nil {
		return nil, ErrUnavailable
	}
	user, e1 := canonicalid.Read(input.UserID)
	var session uuid.NullUUID
	agent, delegated := auth.AdmittedAgent(ctx)
	var use uuid.NullUUID
	if delegated {
		if input.SessionID != "" || agent.UserID != input.UserID {
			return nil, ErrForbidden
		}
		use = uuid.NullUUID{UUID: agent.AgentGrant.UseID, Valid: true}
	} else {
		sid, err := canonicalid.Read(input.SessionID)
		if err != nil {
			return nil, ErrForbidden
		}
		session = uuid.NullUUID{UUID: sid, Valid: true}
	}
	id, e3 := canonicalid.Read(input.ResourceID)
	if e1 != nil || user == uuid.Nil {
		return nil, ErrForbidden
	}
	if e3 != nil || !ValidClass(input.Class) {
		return nil, ErrInvalid
	}
	if strings.TrimSpace(input.Reason) == "" || !utf8.ValidString(input.Reason) || uint64(len(input.Reason)) > s.reasonBytes || strings.IndexFunc(input.Reason, unicode.IsControl) >= 0 {
		return nil, ErrInvalid
	}
	var result *Metadata
	err := store.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		require := func(now time.Time) error {
			if delegated {
				return auth.RequireAgentGrant(ctx, tx, agent, "", true)
			}
			return auth.RequireNativeAdministrativeSession(ctx, tx, user, session.UUID, now)
		}
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		if err = require(now); err != nil {
			return ErrForbidden
		}
		statement := `SELECT id FROM device_groups WHERE id=$1 FOR UPDATE`
		switch input.Class {
		case "brewfile":
			statement = `SELECT id FROM brewfiles WHERE id=$1 FOR UPDATE`
		case "profile_assignment":
			statement = `SELECT id FROM mdm_layer_assignments WHERE id=$1 FOR UPDATE`
		case "setting":
			// These have no single domain row: the ownership key is the lock.
			statement = `SELECT resource_id FROM fleet_config_resource_keys WHERE resource_class='setting' AND resource_id=$1 FOR UPDATE`
		case "platform_default":
			statement = `SELECT resource_id FROM fleet_config_resource_keys WHERE resource_class='platform_default' AND resource_id=$1 FOR UPDATE`
		case PackageAssignment:
			statement = `SELECT id FROM mdm_package_catalogue_assignments WHERE id=$1 FOR UPDATE`
		case AppStoreAssignment:
			statement = `SELECT id FROM mdm_apps_books_group_assignments WHERE id=$1 FOR UPDATE`
		}
		var locked uuid.UUID
		if err = tx.QueryRow(ctx, statement, id).Scan(&locked); errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		} else if err != nil {
			return ErrUnavailable
		}
		// Waiting for a domain writer must not extend a native proof's lifetime.
		now, err = store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		if err = require(now); err != nil {
			return ErrForbidden
		}
		m, err := ReadTx(ctx, tx, input.Class, id, nil)
		if err != nil {
			return err
		}
		if m == nil {
			return ErrNotFound
		}
		if m.State != "code-owned" {
			return ErrConflict
		}
		auditID := uuid.New()
		if _, err = tx.Exec(ctx, `INSERT INTO fleet_config_ownership_suspensions(id,resource_key,receipt_id,actor_user_id,session_id,agent_use_id,reason,occurred_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8)`, auditID, m.ResourceKey, m.ReceiptID, user, session, use, input.Reason, now); err != nil {
			return ErrUnavailable
		}
		if _, err = tx.Exec(ctx, `UPDATE fleet_config_resource_ownership SET state='suspended',version=version+1,suspension_id=$2 WHERE resource_key=$1`, m.ResourceKey, auditID); err != nil {
			return ErrUnavailable
		}
		result, err = ReadTx(ctx, tx, input.Class, id, nil)
		if err != nil || !delegated {
			return err
		}
		if err = require(now); err != nil {
			return ErrForbidden
		}
		return auth.RecordAgentResource(ctx, tx, id.String())
	})
	return result, err
}
