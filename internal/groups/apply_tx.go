package groups

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/secrettarget"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// DefinitionTx is a transaction-scoped declarative group mutation. The caller
// owns the transaction, its authority decision, the namespace lock and the
// protected group writer lease; these
// seams rerun the same definition, endpoint and rule validators as the browser
// mutations and never commit or open a transaction of their own.
type DefinitionTx struct {
	ActorUserID uuid.UUID
	Name        string
	Description *string
	EndpointIDs []string
	// EnrolmentIDs is the whole agentless roster of a static group. Nil keeps
	// the members a revision already has.
	EnrolmentIDs []string
}

// CreateTx inserts a group and its first immutable revision. A non-nil rule
// makes it dynamic; its membership then changes only through evaluation.
func (service *Service) CreateTx(ctx context.Context, tx pgx.Tx, input DefinitionTx, rule *Rule) (uuid.UUID, uint64, error) {
	if !service.valid() || ctx == nil || tx == nil || input.ActorUserID == uuid.Nil {
		return uuid.Nil, 0, ErrInvalid
	}
	description, endpoints, err := service.validateDefinition(input.Name, input.Description, input.EndpointIDs)
	if err != nil {
		return uuid.Nil, 0, err
	}
	enrolments, err := service.validateEnrolmentIDs(endpoints, input.EnrolmentIDs)
	if err != nil {
		return uuid.Nil, 0, err
	}
	var raw []byte
	if rule != nil {
		if len(endpoints) != 0 || len(enrolments) != 0 {
			return uuid.Nil, 0, ErrInvalid
		}
		if raw, err = canonicalRuleJSON(*rule); err != nil {
			return uuid.Nil, 0, err
		}
	}
	if rule != nil {
		if err := validateMigrationWaveReferences(ctx, tx, *rule); err != nil {
			return uuid.Nil, 0, err
		}
	}
	now, err := transactionNow(ctx, tx)
	if err != nil {
		return uuid.Nil, 0, err
	}
	if err := lockActiveEndpoints(ctx, tx, endpoints); err != nil {
		return uuid.Nil, 0, err
	}
	if err := requireNewAgentlessMembers(ctx, tx, enrolments, nil); err != nil {
		return uuid.Nil, 0, err
	}
	groupID := uuid.New()
	if _, err := tx.Exec(ctx, `INSERT INTO device_groups (id,name,description,current_revision,created_by_user_id,created_at,updated_at)
		VALUES ($1,$2,$3,0,$4,$5,$5)`, groupID, input.Name, description, input.ActorUserID, now); err != nil {
		if uniqueViolation(err) {
			return uuid.Nil, 0, ErrConflict
		}
		return uuid.Nil, 0, ErrUnavailable
	}
	if err := insertRevision(ctx, tx, groupID, 1, input.Name, description, membershipDigest(endpoints, enrolments...), endpoints, input.ActorUserID, now, enrolments, true); err != nil {
		return uuid.Nil, 0, err
	}
	if _, err := tx.Exec(ctx, `UPDATE device_groups SET current_revision=1,updated_at=$2 WHERE id=$1`, groupID, now); err != nil {
		return uuid.Nil, 0, ErrUnavailable
	}
	if err := appendGroupCreated(ctx, tx, groupID, input.ActorUserID, now); err != nil {
		return uuid.Nil, 0, err
	}
	if raw != nil {
		var stored []byte
		if err := tx.QueryRow(ctx, `INSERT INTO device_group_rules (group_id,rule,created_by_user_id,created_at,updated_at) VALUES ($1,$2,$3,$4,$4) RETURNING rule`, groupID, raw, input.ActorUserID, now).Scan(&stored); err != nil {
			return uuid.Nil, 0, ErrUnavailable
		}
		if err := appendRuleChange(ctx, tx, groupID, input.ActorUserID, audit.DeviceGroupRuleSet, stored, now); err != nil {
			return uuid.Nil, 0, err
		}
	}
	return groupID, 1, nil
}

// ReviseTx appends the next immutable revision with the supplied definition.
// Dynamic callers pass the current membership so only name/description move.
func (service *Service) ReviseTx(ctx context.Context, tx pgx.Tx, groupID uuid.UUID, input DefinitionTx) (uint64, error) {
	if !service.valid() || ctx == nil || tx == nil || groupID == uuid.Nil || input.ActorUserID == uuid.Nil {
		return 0, ErrInvalid
	}
	description, endpoints, err := service.validateDefinition(input.Name, input.Description, input.EndpointIDs)
	if err != nil {
		return 0, err
	}
	now, err := transactionNow(ctx, tx)
	if err != nil {
		return 0, err
	}
	if err := RequireGroupScopeEdit(ctx, tx, groupID, input.ActorUserID); err != nil {
		return 0, err
	}
	var current int64
	if err := tx.QueryRow(ctx, `SELECT current_revision FROM device_groups WHERE id=$1 FOR UPDATE`, groupID).Scan(&current); errors.Is(err, pgx.ErrNoRows) {
		return 0, ErrNotFound
	} else if err != nil || current <= 0 || current == math.MaxInt64 {
		return 0, ErrUnavailable
	}
	eligible, err := secrettarget.GroupEligible(ctx, tx, groupID)
	if err != nil {
		return 0, ErrUnavailable
	}
	if err := lockActiveEndpoints(ctx, tx, endpoints); err != nil {
		return 0, err
	}
	next := current + 1
	carried, err := carriedEnrolments(ctx, tx, groupID, current)
	if err != nil {
		return 0, err
	}
	enrolments := carried
	if input.EnrolmentIDs != nil {
		if enrolments, err = service.validateEnrolmentIDs(endpoints, input.EnrolmentIDs); err != nil {
			return 0, err
		}
		if err := requireNewAgentlessMembers(ctx, tx, enrolments, carried); err != nil {
			return 0, err
		}
	}
	digest := membershipDigest(endpoints, enrolments...)
	changes, err := definitionChanges(ctx, tx, groupID, current, input.Name, description, digest)
	if err != nil {
		return 0, err
	}
	if err := insertRevision(ctx, tx, groupID, next, input.Name, description, digest, endpoints, input.ActorUserID, now, enrolments, eligible); err != nil {
		return 0, err
	}
	if command, err := tx.Exec(ctx, `UPDATE device_groups SET name=$2,description=$3,current_revision=$4,updated_at=$5 WHERE id=$1`, groupID, input.Name, description, next, now); err != nil || command.RowsAffected() != 1 {
		if uniqueViolation(err) {
			return 0, ErrConflict
		}
		return 0, ErrUnavailable
	}
	if err := appendGroupUpdated(ctx, tx, groupID, input.ActorUserID, now, changes...); err != nil {
		return 0, err
	}
	return uint64(next), nil
}

// SetRuleTx replaces an existing dynamic group's definition. It refuses a
// static group: converting kinds is a different declarative identity. actor is
// the edit's author, for a fleet configuration apply the person who minted its
// token; the apply's own audit event names the token.
func (service *Service) SetRuleTx(ctx context.Context, tx pgx.Tx, groupID, actor uuid.UUID, rule Rule) error {
	if !service.valid() || ctx == nil || tx == nil || groupID == uuid.Nil || actor == uuid.Nil {
		return ErrInvalid
	}
	if err := RequireGroupScopeEdit(ctx, tx, groupID, actor); err != nil {
		return err
	}
	raw, err := canonicalRuleJSON(rule)
	if err != nil {
		return err
	}
	if err := validateMigrationWaveReferences(ctx, tx, rule); err != nil {
		return err
	}
	now, err := transactionNow(ctx, tx)
	if err != nil {
		return err
	}
	var stored []byte
	var editedAt time.Time
	prior, err := secrettarget.ReadNameProtection(ctx, tx)
	if err != nil {
		return ErrUnavailable
	}
	err = tx.QueryRow(ctx, `UPDATE device_group_rules SET rule=$2,updated_at=greatest($3,created_at) WHERE group_id=$1 RETURNING rule,updated_at`, groupID, raw, now).Scan(&stored, &editedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return ErrUnavailable
	}
	if err := recordRuleEdit(ctx, tx, groupID, actor, stored, editedAt); err != nil {
		return err
	}
	if err := prior.CloseNewlyProtectedRenames(ctx, tx, actor, editedAt); err != nil {
		return ErrUnavailable
	}
	return appendRuleChange(ctx, tx, groupID, actor, audit.DeviceGroupRuleReplaced, stored, editedAt)
}

// CurrentEndpointIDsTx reads the current revision's membership in the caller's
// transaction, so a dynamic rename keeps its evaluated members exactly.
func (service *Service) CurrentEndpointIDsTx(ctx context.Context, tx pgx.Tx, groupID uuid.UUID) ([]string, error) {
	if service == nil || ctx == nil || tx == nil || groupID == uuid.Nil {
		return nil, ErrInvalid
	}
	var current int64
	if err := tx.QueryRow(ctx, `SELECT current_revision FROM device_groups WHERE id=$1`, groupID).Scan(&current); errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	} else if err != nil || current <= 0 {
		return nil, ErrUnavailable
	}
	revision, err := loadRevision(ctx, tx, groupID, current)
	if err != nil {
		return nil, err
	}
	return revision.EndpointIDs, nil
}

func canonicalRuleJSON(rule Rule) ([]byte, error) {
	canonical, err := CanonicalizeRule(rule)
	if err != nil {
		return nil, err
	}
	// Fleet Config does not author published-roster dependencies or assigned
	// directory rules. Those inputs belong to the ordinary group writer.
	if OrdinaryRuleOnly(canonical) {
		return nil, ErrInvalid
	}
	raw, err := json.Marshal(canonical)
	if err != nil {
		return nil, ErrInvalid
	}
	return raw, nil
}

func transactionNow(ctx context.Context, tx pgx.Tx) (time.Time, error) {
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return time.Time{}, ErrUnavailable
	}
	return now, nil
}
