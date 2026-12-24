package retentionpolicy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/retention"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

type UpdateRequest struct {
	actorOwnerID      uuid.UUID
	actorSessionID    uuid.UUID
	expectedRevision  uint64
	idempotencyKey    string
	reason            string
	confirmShortening bool
	changes           map[Class]*uint64
}

func NewUpdateRequest(actorOwnerID, actorSessionID string, expectedRevision uint64, idempotencyKey, reason string, confirmShortening bool, changes map[Class]*uint64) (UpdateRequest, error) {
	return NewUpdateForActor(auth.Session{UserID: actorOwnerID, ID: actorSessionID, Scope: auth.GeneralSession}, expectedRevision, idempotencyKey, reason, confirmShortening, changes)
}

// NewUpdateForActor validates the same update for a browser or an admitted grant.
func NewUpdateForActor(session auth.Session, expectedRevision uint64, idempotencyKey, reason string, confirmShortening bool, changes map[Class]*uint64) (UpdateRequest, error) {
	actor, sid, err := auth.OperationIdentity(session)
	if err != nil || expectedRevision == 0 || expectedRevision > uint64(^uint64(0)>>1) || !visibleKey(idempotencyKey) || len(reason) < 8 || len(reason) > 500 || strings.TrimSpace(reason) != reason || len(changes) == 0 {
		return UpdateRequest{}, ErrInvalidPolicy
	}
	copyChanges := make(map[Class]*uint64, len(changes))
	for class, value := range changes {
		if !ValidSelection(class, value) {
			return UpdateRequest{}, ErrInvalidPolicy
		}
		if value == nil {
			copyChanges[class] = nil
		} else {
			copied := *value
			copyChanges[class] = &copied
		}
	}
	return UpdateRequest{actorOwnerID: actor, actorSessionID: sid, expectedRevision: expectedRevision, idempotencyKey: idempotencyKey, reason: reason, confirmShortening: confirmShortening, changes: copyChanges}, nil
}

type Service struct{ pool *pgxpool.Pool }

func NewService(pool *pgxpool.Pool) *Service { return &Service{pool: pool} }

// CurrentInTransaction validates the complete current stated policy. Callers
// combining policy and data reads must use a repeatable-read transaction.
func CurrentInTransaction(ctx context.Context, tx pgx.Tx) (Policy, error) {
	if ctx == nil || tx == nil {
		return Policy{}, ErrUnavailable
	}
	return readPolicy(ctx, tx)
}

func (service *Service) Current(ctx context.Context) (Policy, error) {
	if service == nil || service.pool == nil || ctx == nil {
		return Policy{}, ErrUnavailable
	}
	var policy Policy
	err := store.WithTx(ctx, service.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		var err error
		policy, err = readPolicy(ctx, tx)
		return err
	})
	if err != nil {
		return Policy{}, ErrUnavailable
	}
	return policy, nil
}

// OwnerView combines the current policy with an advisory verdict for retention writes.
type OwnerView struct {
	Policy         Policy `json:"policy"`
	WriteAvailable bool   `json:"writeAvailable"`
}

func (service *Service) CurrentForOwner(ctx context.Context, session auth.Session) (OwnerView, error) {
	if service == nil || service.pool == nil || ctx == nil {
		return OwnerView{}, ErrForbidden
	}
	var view OwnerView
	err := store.WithTx(ctx, service.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		if err := auth.RequireActorCapabilityRead(ctx, tx, session, now, authz.GovernanceRead); err != nil {
			return ErrForbidden
		}
		view.Policy, err = readPolicy(ctx, tx)
		if err != nil {
			return err
		}
		view.WriteAvailable = retention.GovernanceWriteAvailable(ctx, tx, session, now)
		return nil
	})
	if err != nil {
		if errors.Is(err, ErrForbidden) {
			return OwnerView{}, ErrForbidden
		}
		return OwnerView{}, ErrUnavailable
	}
	return view, nil
}

func (service *Service) Cutoff(ctx context.Context, class Class, now time.Time) (time.Time, bool, error) {
	if _, ok := boundFor(class); !ok {
		return time.Time{}, false, ErrUnknownClass
	}
	if now.IsZero() {
		return time.Time{}, false, ErrInvalidPolicy
	}
	policy, err := service.Current(ctx)
	if err != nil {
		return time.Time{}, false, err
	}
	item := policy.Item(class)
	if item.RetentionDays == nil {
		return time.Time{}, false, nil
	}
	days := int(*item.RetentionDays) // #nosec G115 -- readPolicy enforces the catalogue maximum of 36,500 days.
	return now.UTC().AddDate(0, 0, -days), true, nil
}

// BindRun snapshots the complete effective policy onto one claimed scheduler
// parent. Call it in the same transaction as the parent claim.
func (service *Service) BindRun(ctx context.Context, tx pgx.Tx, runID string) error {
	if service == nil || service.pool == nil || tx == nil {
		return ErrUnavailable
	}
	id, err := canonicalid.Read(runID)
	if err != nil {
		return ErrInvalidPolicy
	}
	// A reclaimed parent already has its immutable authority. Consult it before
	// sampling mutable stated policy, which may have advanced since the claim.
	var existing int
	err = tx.QueryRow(ctx, `SELECT 1 FROM retention_policy_run_snapshots WHERE run_id=$1`, id).Scan(&existing)
	if err == nil {
		_, err = readRunPolicy(ctx, tx, id)
		return err
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return ErrUnavailable
	}
	policy, err := readPolicy(ctx, tx)
	if err != nil {
		return err
	}
	// Older schedulers omitted command analytics even for a bounded policy.
	// Record the selection rule with the parent so health can still validate
	// completed runs across a rolling upgrade.
	encoded, err := json.Marshal(struct {
		Policy
		CommandAnalyticsScheduled bool `json:"commandAnalyticsScheduled"`
	}{policy, true})
	if err != nil {
		return ErrUnavailable
	}
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return ErrUnavailable
	}
	if _, err := tx.Exec(ctx, `INSERT INTO retention_policy_run_snapshots(run_id,revision,policy,bound_at) VALUES($1,$2,$3,$4) ON CONFLICT (run_id) DO NOTHING`, id, policy.Revision, encoded, now.UTC()); err != nil {
		return ErrUnavailable
	}
	if _, err := readRunPolicy(ctx, tx, id); err != nil {
		return ErrUnavailable
	}
	return nil
}

// RunPolicyInTransaction validates the immutable parent snapshot in a caller's
// read transaction. It has no current-singleton dependency.
func RunPolicyInTransaction(ctx context.Context, tx pgx.Tx, runID uuid.UUID) (Policy, error) {
	if ctx == nil || tx == nil || runID == uuid.Nil {
		return Policy{}, ErrUnavailable
	}
	return readRunPolicy(ctx, tx, runID)
}

func (service *Service) RunPolicy(ctx context.Context, runID string) (Policy, error) {
	if service == nil || service.pool == nil {
		return Policy{}, ErrUnavailable
	}
	id, err := canonicalid.Read(runID)
	if err != nil {
		return Policy{}, ErrInvalidPolicy
	}
	return readRunPolicy(ctx, service.pool, id)
}

func (service *Service) Update(ctx context.Context, request UpdateRequest) (Policy, error) {
	if service == nil || service.pool == nil || ctx == nil || request.actorOwnerID == uuid.Nil || len(request.changes) == 0 {
		return Policy{}, ErrUnavailable
	}
	var result Policy
	err := store.WithTx(ctx, service.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		if err := retention.RequireGovernanceMutation(ctx, tx, request.actorOwnerID, request.actorSessionID, now); err != nil {
			return ErrForbidden
		}
		actor, _ := auth.AdmittedAgent(ctx)
		if request.actorSessionID != uuid.Nil {
			actor = auth.Session{}
		}
		digest := auth.OperationDigest(actor, "brewmdm.retention-policy.idempotency/v1\x00"+request.idempotencyKey)
		fingerprint := requestFingerprint(request)
		var storedFingerprint, storedPolicy []byte
		var storedActor uuid.UUID
		err = tx.QueryRow(ctx, `SELECT request_fingerprint,effective_policy,actor_owner_user_id FROM retention_policy_change_events WHERE idempotency_digest=$1`, digest[:]).Scan(&storedFingerprint, &storedPolicy, &storedActor)
		if err == nil {
			if storedActor != request.actorOwnerID || !bytes.Equal(storedFingerprint, fingerprint) || json.Unmarshal(storedPolicy, &result) != nil {
				return ErrConflict
			}
			return nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return ErrUnavailable
		}
		var revision int64
		if err := tx.QueryRow(ctx, `SELECT revision FROM retention_policy_state WHERE singleton FOR UPDATE`).Scan(&revision); err != nil || revision <= 0 {
			return ErrUnavailable
		}
		if uint64(revision) != request.expectedRevision {
			return ErrConflict
		}
		previous, err := readPolicy(ctx, tx)
		if err != nil {
			return err
		}
		shortening := false
		for class, next := range request.changes {
			current := previous.Item(class).RetentionDays
			if next != nil && (current == nil || *next < *current) {
				shortening = true
			}
		}
		if shortening && !request.confirmShortening {
			return ErrShorteningConfirmationRequired
		}
		nextRevision := revision + 1
		for class, value := range request.changes {
			command, err := tx.Exec(ctx, `UPDATE retention_class_policies SET retention_days=$1,revision=$2,updated_by_owner_user_id=$3,updated_at=$4 WHERE retention_class=$5`, nullableDays(value), nextRevision, request.actorOwnerID, now.UTC(), class)
			if err != nil || command.RowsAffected() != 1 {
				return ErrUnavailable
			}
		}
		if command, err := tx.Exec(ctx, `UPDATE retention_policy_state SET revision=$1,updated_by_owner_user_id=$2,updated_at=$3 WHERE singleton AND revision=$4`, nextRevision, request.actorOwnerID, now.UTC(), revision); err != nil || command.RowsAffected() != 1 {
			return ErrConflict
		}
		result, err = readPolicy(ctx, tx)
		if err != nil {
			return err
		}
		previousJSON, _ := json.Marshal(previous)
		effectiveJSON, _ := json.Marshal(result)
		if _, err := tx.Exec(ctx, `INSERT INTO retention_policy_change_events(revision,actor_owner_user_id,idempotency_digest,request_fingerprint,previous_policy,effective_policy,shortening_confirmed,reason,occurred_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)`, nextRevision, request.actorOwnerID, digest[:], fingerprint, previousJSON, effectiveJSON, shortening && request.confirmShortening, request.reason, now.UTC()); err != nil {
			return ErrUnavailable
		}
		var event uuid.UUID
		if err := tx.QueryRow(ctx, `INSERT INTO audit_events(event_type,actor_user_id,occurred_at,data) VALUES('retention.policy.changed',$1,$2,jsonb_build_object('revision',$3::bigint)) RETURNING id`, request.actorOwnerID, now.UTC(), nextRevision).Scan(&event); err != nil {
			return ErrUnavailable
		}
		if actor.AgentGrant != nil {
			if err := retention.RequireGovernanceMutation(ctx, tx, request.actorOwnerID, request.actorSessionID, now); err != nil {
				return ErrForbidden
			}
			return audit.LinkAgentEvent(ctx, tx, event)
		}
		return nil
	})
	if err != nil {
		for _, known := range []error{ErrForbidden, ErrConflict, ErrShorteningConfirmationRequired, ErrInvalidPolicy} {
			if errors.Is(err, known) {
				return Policy{}, known
			}
		}
		return Policy{}, ErrUnavailable
	}
	return result, nil
}

type queryer interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
	QueryRow(context.Context, string, ...any) pgx.Row
}

func readRunPolicy(ctx context.Context, db interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}, runID uuid.UUID) (Policy, error) {
	var encoded []byte
	var revision int64
	if err := db.QueryRow(ctx, `SELECT revision, policy FROM retention_policy_run_snapshots WHERE run_id=$1`, runID).Scan(&revision, &encoded); err != nil {
		return Policy{}, ErrUnavailable
	}
	var policy Policy
	if json.Unmarshal(encoded, &policy) != nil || revision <= 0 || policy.Revision != uint64(revision) || len(policy.Items) != len(catalogue) {
		return Policy{}, ErrUnavailable
	}
	for index, bound := range catalogue {
		item := policy.Items[index]
		if item.Class != bound.Class || item.DisplayName != bound.DisplayName || item.MinimumDays != bound.MinimumDays || item.MaximumDays != bound.MaximumDays || item.AuditFloorDays != bound.AuditFloorDays || item.UnboundedAllowed != bound.UnboundedAllowed || !ValidSelection(item.Class, item.RetentionDays) {
			return Policy{}, ErrUnavailable
		}
	}
	return policy, nil
}

func readPolicy(ctx context.Context, db queryer) (Policy, error) {
	var revision int64
	var updatedAt time.Time
	if err := db.QueryRow(ctx, `SELECT revision,updated_at FROM retention_policy_state WHERE singleton`).Scan(&revision, &updatedAt); err != nil || revision <= 0 {
		return Policy{}, ErrUnavailable
	}
	rows, err := db.Query(ctx, `SELECT retention_class,display_name,retention_days,minimum_days,maximum_days,audit_floor_days,unbounded_allowed FROM retention_class_policies ORDER BY retention_class`)
	if err != nil {
		return Policy{}, ErrUnavailable
	}
	defer rows.Close()
	byClass := make(map[Class]Item, len(catalogue))
	for rows.Next() {
		var class Class
		var display string
		var value *int64
		var minimum, maximum, floor int64
		var unbounded bool
		if rows.Scan(&class, &display, &value, &minimum, &maximum, &floor, &unbounded) != nil || minimum < 0 || maximum < 0 || floor < 0 {
			return Policy{}, ErrUnavailable
		}
		var days *uint64
		if value != nil {
			if *value < 0 {
				return Policy{}, ErrUnavailable
			}
			converted := uint64(*value)
			days = &converted
		}
		item := Item{class, display, days, uint64(minimum), uint64(maximum), uint64(floor), unbounded}
		bound, ok := boundFor(class)
		if !ok || bound.DisplayName != display || bound.MinimumDays != item.MinimumDays || bound.MaximumDays != item.MaximumDays || bound.AuditFloorDays != item.AuditFloorDays || bound.UnboundedAllowed != unbounded || !ValidSelection(class, days) {
			return Policy{}, ErrUnavailable
		}
		byClass[class] = item
	}
	if rows.Err() != nil || len(byClass) != len(catalogue) {
		return Policy{}, ErrUnavailable
	}
	items := make([]Item, 0, len(catalogue))
	for _, bound := range catalogue {
		item, ok := byClass[bound.Class]
		if !ok {
			return Policy{}, ErrUnavailable
		}
		items = append(items, item)
	}
	return Policy{Revision: uint64(revision), Items: items, UpdatedAt: updatedAt.UTC()}, nil
}

func nullableDays(value *uint64) any {
	if value == nil {
		return nil
	}
	return int64(*value) // #nosec G115 -- NewUpdateRequest enforces the fixed catalogue maximum of 36,500 days.
}

func visibleKey(value string) bool {
	if value == "" || strings.Contains(value, ",") {
		return false
	}
	for _, b := range []byte(value) {
		if b < 0x21 || b > 0x7e {
			return false
		}
	}
	return true
}

func requestFingerprint(request UpdateRequest) []byte {
	material := []byte("brewmdm.retention-policy.request/v1\x00")
	material = binary.BigEndian.AppendUint64(material, request.expectedRevision)
	material = append(material, request.actorOwnerID[:]...)
	material = append(material, request.reason...)
	if request.confirmShortening {
		material = append(material, 1)
	} else {
		material = append(material, 0)
	}
	for _, bound := range catalogue {
		value, changed := request.changes[bound.Class]
		if !changed {
			continue
		}
		material = append(material, 0, byte(len(bound.Class))) // #nosec G115 -- catalogue class names are fixed and shorter than 256 bytes.
		material = append(material, bound.Class...)
		if value == nil {
			material = append(material, 0)
		} else {
			material = append(material, 1)
			material = binary.BigEndian.AppendUint64(material, *value)
		}
	}
	digest := sha256.Sum256(material)
	return digest[:]
}
