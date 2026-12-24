// Package appconfig authors and assigns write-only managed application
// dictionaries for imperative delivery.
package appconfig

import (
	"context"
	"encoding/json"
	"errors"
	"regexp"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-protocol/go/appobservation"
)

var (
	ErrForbidden           = errors.New("app configuration authority required")
	ErrInvalid             = errors.New("invalid app configuration")
	ErrConflict            = errors.New("app configuration or target changed")
	ErrTargetIneligible    = errors.New("target cannot receive imperative app configuration")
	ErrDeclarativeConflict = errors.New("app is managed declaratively on the target")
	bundlePattern          = regexp.MustCompile(`^[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$`)
)

// Metadata is the only projection returned to the library.
type Metadata struct {
	Bundle    string    `json:"bundleIdentifier"`
	Revision  int64     `json:"revision"`
	CreatedAt time.Time `json:"createdAt"`
}

type Page struct {
	Configurations []Metadata `json:"configurations"`
	Next           string     `json:"next,omitempty"`
}

type Service struct {
	pool      *pgxpool.Pool
	envelope  *brewcrypto.InstanceDEKManager
	pageItems uint64
}

func New(pool *pgxpool.Pool, envelope *brewcrypto.InstanceDEKManager, limits adminapi.Limits) (*Service, error) {
	if pool == nil || envelope == nil || limits.PageItems == 0 {
		return nil, errors.New("app configuration dependencies missing")
	}
	return &Service{pool: pool, envelope: envelope, pageItems: limits.PageItems}, nil
}

func validBundle(bundle string) bool {
	return len(bundle) <= appobservation.AppObservationReceiptsV1BundleIdentifierUtf8Bytes && bundlePattern.MatchString(bundle)
}

// List returns one current revision per bundle, never sealed material.
func (s *Service) List(ctx context.Context, actor auth.Session, after string) (Page, error) {
	if after != "" && !validBundle(after) {
		return Page{}, ErrInvalid
	}
	page := Page{Configurations: []Metadata{}}
	err := pgx.BeginTxFunc(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		if err = auth.RequireActorCapabilityRead(ctx, tx, actor, now, authz.OperationsCreate); err != nil {
			return authorityError(err)
		}
		rows, err := tx.Query(ctx, `SELECT DISTINCT ON (bundle_identifier) bundle_identifier,revision,created_at
FROM mdm_app_config_revisions WHERE bundle_identifier > $1
ORDER BY bundle_identifier,revision DESC LIMIT $2`, after, s.pageItems+1)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			if uint64(len(page.Configurations)) == s.pageItems {
				page.Next = page.Configurations[len(page.Configurations)-1].Bundle
				break
			}
			var m Metadata
			if err := rows.Scan(&m.Bundle, &m.Revision, &m.CreatedAt); err != nil {
				return err
			}
			page.Configurations = append(page.Configurations, m)
		}
		return rows.Err()
	})
	return page, err
}

func authorityError(err error) error {
	if errors.Is(err, auth.ErrSessionUnavailable) {
		return ErrForbidden
	}
	return err
}

// Save compares against the head under a bundle lock, including on first use.
func (s *Service) Save(ctx context.Context, actor auth.Session, bundle string, expected int64, xml string) (Metadata, error) {
	if !validBundle(bundle) || expected < 0 {
		return Metadata{}, ErrInvalid
	}
	user, sid, err := auth.OperationIdentity(actor)
	if err != nil {
		return Metadata{}, ErrForbidden
	}
	raw, err := dictionary(xml, adminapi.MustMDMSettingsLimitsV1().ProfileUploadBytes)
	if err != nil {
		return Metadata{}, ErrInvalid
	}
	defer clear(raw)
	out := Metadata{Bundle: bundle}
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		if err = requireWrite(ctx, tx, actor, now, user, sid); err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, `SELECT pg_advisory_xact_lock(`+bundleLockKey+`)`, bundle); err != nil {
			return err
		}
		var head int64
		if err = tx.QueryRow(ctx, `SELECT coalesce(max(revision),0) FROM mdm_app_config_revisions WHERE bundle_identifier=$1`, bundle).Scan(&head); err != nil {
			return err
		}
		if head != expected {
			return ErrConflict
		}
		out.Revision = head + 1
		sealed, err := s.envelope.SealMDMAppConfigurationInTx(ctx, tx, bundle, out.Revision, raw)
		if err != nil {
			return err
		}
		if err = tx.QueryRow(ctx, `INSERT INTO mdm_app_config_revisions
(bundle_identifier,revision,created_by_user_id,dek_generation,aad_version,nonce,ciphertext,tag)
VALUES($1,$2,$3,$4,$5,$6,$7,$8) RETURNING created_at`, bundle, out.Revision, user,
			sealed.DEKGeneration, sealed.AADVersion, sealed.Nonce, sealed.Ciphertext, sealed.Tag).Scan(&out.CreatedAt); err != nil {
			return err
		}
		return recordSave(ctx, tx, user, sid, actor.AgentGrant, out)
	})
	return out, err
}

func recordSave(ctx context.Context, tx pgx.Tx, user, sid uuid.UUID, grant *auth.AgentGrant, m Metadata) error {
	data := map[string]any{"schemaVersion": 1, "bundleIdentifier": m.Bundle, "revision": m.Revision}
	if grant == nil {
		data["sessionId"] = sid.String()
	} else {
		data["agentCredentialId"] = grant.TokenID.String()
		data["agentUseId"] = grant.UseID.String()
	}
	body, err := json.Marshal(data)
	if err != nil {
		return err
	}
	var event uuid.UUID
	if err = tx.QueryRow(ctx, `INSERT INTO audit_events(event_type,actor_user_id,occurred_at,data) VALUES('mdm.app-configuration.saved',$1,$2,$3::jsonb) RETURNING id`, user, m.CreatedAt, body).Scan(&event); err != nil {
		return err
	}
	if grant != nil {
		if err = audit.LinkAgentEvent(audit.WithAgentUse(ctx, grant.UseID), tx, event); err != nil {
			return err
		}
	}
	_, err = tx.Exec(ctx, `INSERT INTO outbox_events(topic,payload,created_at,available_at) VALUES('audit.event-recorded',jsonb_build_object('auditEventId',$1::text),$2,$2)`, event.String(), m.CreatedAt)
	return err
}
