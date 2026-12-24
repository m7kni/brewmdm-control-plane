package brewfile

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"math"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/policy"
	"github.com/m7kni/brewmdm-control-plane/internal/policyname"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

// CreateTx is the transaction-scoped declarative create. The caller owns the
// transaction and authority decision; the same input and target validators
// as the browser Create run here, and nothing is committed or activated.
func (s *Service) CreateTx(ctx context.Context, tx pgx.Tx, actor uuid.UUID, input CreateInput) (Set, error) {
	if err := s.validApplyInput(ctx, tx, actor, input); err != nil {
		return Set{}, err
	}
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return Set{}, ErrUnavailable
	}
	return s.insertTx(ctx, tx, actor, now, input)
}

// UpdateTx replaces an existing Brewfile's authored definition. The database
// trigger advances configuration_revision; compiled policy is untouched.
func (s *Service) UpdateTx(ctx context.Context, tx pgx.Tx, actor uuid.UUID, id uuid.UUID, input CreateInput) (Set, error) {
	if err := s.validApplyInput(ctx, tx, actor, input); err != nil {
		return Set{}, err
	}
	if id == uuid.Nil {
		return Set{}, ErrInvalidInput
	}
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return Set{}, ErrUnavailable
	}
	var locked uuid.UUID
	if err := tx.QueryRow(ctx, `SELECT id FROM brewfiles WHERE id=$1 FOR UPDATE`, id).Scan(&locked); errors.Is(err, pgx.ErrNoRows) {
		return Set{}, ErrNotFound
	} else if err != nil {
		return Set{}, ErrUnavailable
	}
	groupID, revision, priority, deviceID, err := resolveTargetTx(ctx, tx, actor, now, input)
	if err != nil {
		return Set{}, err
	}
	updated := s.now().UTC().Truncate(time.Second)
	digest := sha256.Sum256([]byte(input.Source))
	command, err := tx.Exec(ctx, `UPDATE brewfiles SET name=$2,source=$3,source_digest=$4,authoritative=$5,target_group_id=$6,target_group_revision=$7,target_group_priority=$8,target_device_id=$9,updated_at=greatest($10,created_at) WHERE id=$1`, id, input.Name, []byte(input.Source), digest[:], input.Authoritative, groupID, revision, priority, deviceID, updated)
	if err != nil || command.RowsAffected() != 1 {
		return Set{}, ErrUnavailable
	}
	return loadSet(ctx, tx, id.String())
}

func (s *Service) validApplyInput(ctx context.Context, tx pgx.Tx, actor uuid.UUID, input CreateInput) error {
	if s == nil || ctx == nil || tx == nil || actor == uuid.Nil || input.Name == "" || !validTarget(input.TargetGroup) || !validDeviceTarget(input.TargetDeviceID) || (input.TargetGroup != nil && input.TargetDeviceID != nil) {
		return ErrInvalidInput
	}
	if _, err := Parse(input.Source); err != nil {
		return ErrInvalidInput
	}
	return nil
}

func (s *Service) insertTx(ctx context.Context, tx pgx.Tx, actor uuid.UUID, databaseNow time.Time, input CreateInput) (Set, error) {
	groupID, revision, priority, deviceID, err := resolveTargetTx(ctx, tx, actor, databaseNow, input)
	if err != nil {
		return Set{}, err
	}
	now := s.now().UTC().Truncate(time.Second)
	id := uuid.New()
	digest := sha256.Sum256([]byte(input.Source))
	if _, e := tx.Exec(ctx, `INSERT INTO brewfiles(id,name,source,source_digest,authoritative,target_group_id,target_group_revision,target_group_priority,target_device_id,created_by_user_id,created_at,updated_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$11)`, id, input.Name, []byte(input.Source), digest[:], input.Authoritative, groupID, revision, priority, deviceID, actor, now); e != nil {
		return Set{}, ErrUnavailable
	}
	return Set{ConfigurationRevision: 1, ID: id.String(), Name: input.Name, Source: input.Source, Authoritative: input.Authoritative, TargetGroup: input.TargetGroup, TargetDeviceID: input.TargetDeviceID, CreatedAt: now, UpdatedAt: now}, nil
}

// resolveTargetTx keeps the browser rule: a group target names an existing
// immutable revision and must agree with the group's single Brewfile priority.
func resolveTargetTx(ctx context.Context, tx pgx.Tx, actor uuid.UUID, databaseNow time.Time, input CreateInput) (groupID, revision, priority, deviceID any, err error) {
	if input.TargetGroup != nil {
		groupID = input.TargetGroup.GroupID
		revision = int64(input.TargetGroup.Revision) // #nosec G115 -- validTarget bounds the value to MaxInt64.
		priority = input.TargetGroup.Priority
		var exists bool
		assigned, e := tx.Exec(ctx, `INSERT INTO device_group_brewfile_priorities(group_id,priority,assigned_by_user_id,assigned_at)
			SELECT $1,$2,$3,$4 WHERE EXISTS(SELECT 1 FROM device_groups WHERE id=$1)
			ON CONFLICT (group_id) DO NOTHING`, groupID, priority, actor, databaseNow)
		if e != nil {
			return nil, nil, nil, nil, ErrUnavailable
		}
		// The group's first Brewfile gives it its priority for good.
		if assigned.RowsAffected() == 1 {
			if e := appendGroupPriority(ctx, tx, input.TargetGroup.GroupID, actor, databaseNow); e != nil {
				return nil, nil, nil, nil, e
			}
		}
		if e := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM device_group_revisions AS revision_record JOIN device_group_brewfile_priorities AS group_priority ON group_priority.group_id=revision_record.group_id WHERE revision_record.group_id=$1 AND revision_record.revision=$2 AND group_priority.priority=$3)`, groupID, revision, priority).Scan(&exists); e != nil || !exists {
			return nil, nil, nil, nil, ErrInvalidInput
		}
	}
	if input.TargetDeviceID != nil {
		deviceID = *input.TargetDeviceID
		var exists bool
		if e := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM managed_endpoints WHERE id=$1 AND status='active')`, deviceID).Scan(&exists); e != nil || !exists {
			return nil, nil, nil, nil, ErrInvalidInput
		}
	}
	return groupID, revision, priority, deviceID, nil
}

// CompileAuthoring compiles one source onto a supplied payload. Runtime
// publication uses CompilePublishedTx to account for previous declarations.
func CompileAuthoring(base protocol.EffectivePolicyPayloadV2, source string, authoritative bool) (protocol.EffectivePolicyPayloadV2, policy.AuthoringInput, error) {
	document, err := Parse(source)
	if err != nil {
		return protocol.EffectivePolicyPayloadV2{}, policy.AuthoringInput{}, ErrUnavailable
	}
	payload, err := document.CompileInto(base, authoritative)
	if err != nil {
		return protocol.EffectivePolicyPayloadV2{}, policy.AuthoringInput{}, ErrInvalidInput
	}
	authoring, err := policy.NewAuthoringInputWithTerms(payload.Formulae, payload.Casks, payload.ForbiddenLicences, payload.ForbiddenPackages, payload.AllowedTaps)
	if err != nil {
		return protocol.EffectivePolicyPayloadV2{}, policy.AuthoringInput{}, ErrInvalidInput
	}
	return payload, authoring, nil
}

// CurrentPolicyPayloadTx reads the current fleet baseline payload inside the
// caller's transaction, under the names browser activation reads.
func CurrentPolicyPayloadTx(ctx context.Context, tx pgx.Tx) (protocol.EffectivePolicyPayloadV2, error) {
	if ctx == nil || tx == nil {
		return protocol.EffectivePolicyPayloadV2{}, ErrInvalidInput
	}
	var raw []byte
	err := tx.QueryRow(ctx, `SELECT canonical_payload FROM policy_baselines WHERE revision=(SELECT current_baseline_revision FROM policy_state WHERE singleton=true)`).Scan(&raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return emptyPayload(), nil
	}
	// Do not publish a replacement baseline if this reader would silently
	// discard unnegotiated tap trust. Admission is a separate term.
	var current struct {
		protocol.EffectivePolicyPayloadV2
		TapTrust json.RawMessage `json:"tapTrust"`
	}
	if err != nil || json.Unmarshal(raw, &current) != nil || current.TapTrust != nil {
		return protocol.EffectivePolicyPayloadV2{}, errors.Join(ErrUnavailable, err)
	}
	payload, _ := policyname.Stored(current.EffectivePolicyPayloadV2)
	return payload, nil
}

// RecordCompiledTx records the signed revision a Brewfile compiled into; it is
// not an authored change, so configuration_revision does not advance. Source
// and authoring mode come from the locked row accepted by this publication.
func (s *Service) RecordCompiledTx(ctx context.Context, tx pgx.Tx, id uuid.UUID, revision uint64) error {
	if s == nil || ctx == nil || tx == nil || id == uuid.Nil || revision == 0 || revision > math.MaxInt64 {
		return ErrInvalidInput
	}
	now := s.now().UTC().Truncate(time.Second)
	command, err := tx.Exec(ctx, `UPDATE brewfiles SET compiled_policy_revision=$2,updated_at=greatest($3,created_at) WHERE id=$1`, id, int64(revision), now) // #nosec G115 -- bounded to MaxInt64 above.
	if err != nil || command.RowsAffected() != 1 {
		return errors.Join(ErrUnavailable, err)
	}
	_, err = tx.Exec(ctx, `INSERT INTO brewfile_policy_contributions(brewfile_id,source,authoritative,configuration_revision,policy_revision,target_group_id,target_group_revision,target_group_priority,target_device_id)
        SELECT id,source,authoritative,configuration_revision,compiled_policy_revision,target_group_id,target_group_revision,target_group_priority,target_device_id FROM brewfiles WHERE id=$1
        ON CONFLICT (brewfile_id) DO UPDATE SET source=EXCLUDED.source,authoritative=EXCLUDED.authoritative,configuration_revision=EXCLUDED.configuration_revision,policy_revision=EXCLUDED.policy_revision,target_group_id=EXCLUDED.target_group_id,target_group_revision=EXCLUDED.target_group_revision,target_group_priority=EXCLUDED.target_group_priority,target_device_id=EXCLUDED.target_device_id`, id)
	if err != nil {
		return errors.Join(ErrUnavailable, err)
	}
	return nil
}

// appendGroupPriority audits a group gaining its Brewfile priority, naming an
// agent's credential beside the issuing Owner.
func appendGroupPriority(ctx context.Context, tx pgx.Tx, group string, actor uuid.UUID, at time.Time) error {
	groupID, err := uuid.Parse(group)
	if err != nil {
		return ErrInvalidInput
	}
	fact := audit.DeviceGroupChange{Actor: actor, Group: groupID, At: at.UTC()}
	if agent, delegated := auth.AdmittedAgent(ctx); delegated {
		fact.AgentCredential = agent.AgentGrant.TokenID
	}
	entry, err := audit.NewDeviceGroupUpdated(fact, audit.DeviceGroupPriority)
	if err != nil {
		return ErrUnavailable
	}
	if err := audit.NewPostgresAppender().Append(ctx, tx, entry); err != nil {
		return ErrUnavailable
	}
	return nil
}
