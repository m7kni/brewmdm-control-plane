package brewfile

import (
	"context"
	"crypto/sha256"
	"errors"
	"math"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/codeownership"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/policy"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

var (
	ErrInvalidInput = errors.New("brewfile input is invalid")
	ErrForbidden    = errors.New("brewfile action is forbidden")
	ErrUnavailable  = errors.New("brewfile service is unavailable")
	ErrNotFound     = errors.New("brewfile is not found")
)

type SelectorConflictError = policy.SelectorConflictError

type TargetGroup struct {
	GroupID  string `json:"groupId"`
	Revision uint64 `json:"revision"`
	Priority int    `json:"priority"`
}
type Set struct {
	ConfigurationRevision  uint64                  `json:"configurationRevision"`
	Ownership              *codeownership.Metadata `json:"ownership"`
	ID                     string                  `json:"id"`
	Name                   string                  `json:"name"`
	Source                 string                  `json:"source"`
	Authoritative          bool                    `json:"authoritative"`
	TargetGroup            *TargetGroup            `json:"targetGroup"`
	TargetDeviceID         *string                 `json:"targetDeviceId"`
	CurrentPolicyRevision  uint64                  `json:"currentPolicyRevision"`
	CompiledPolicyRevision *uint64                 `json:"compiledPolicyRevision"`
	CreatedAt              time.Time               `json:"createdAt"`
	UpdatedAt              time.Time               `json:"updatedAt"`
}
type History struct {
	EndpointID        string     `json:"endpointId"`
	PolicyRevision    uint64     `json:"policyRevision"`
	EffectiveRevision uint64     `json:"effectiveRevision"`
	Event             string     `json:"event"`
	SelectorKind      string     `json:"selectorKind"`
	RecordedAt        time.Time  `json:"recordedAt"`
	ApplicationState  string     `json:"applicationState"`
	ApplicationReason *string    `json:"applicationReason"`
	ApplicationAt     *time.Time `json:"applicationAt"`
	ApplicationSeenAt *time.Time `json:"applicationSeenAt"`
}
type CreateInput struct {
	Name, Source   string
	Authoritative  bool
	TargetGroup    *TargetGroup
	TargetDeviceID *string
}
type ActivateInput struct {
	ID                 string
	ExpectedRevision   uint64
	IdempotencyDigest  endpoint.IdempotencyDigest
	RequestFingerprint endpoint.RequestFingerprint
}
type ActivationReceipt struct {
	Brewfile Set                      `json:"brewfile"`
	Policy   policy.ActivationReceipt `json:"policy"`
	History  []History                `json:"history"`
}
type Activator interface {
	ActivateInTx(context.Context, pgx.Tx, policy.ActivationRequest) (policy.ActivationReceipt, error)
	ActivateScopedInTx(context.Context, pgx.Tx, policy.ScopedActivationRequest) (policy.ActivationReceipt, error)
}
type Service struct {
	pool       *pgxpool.Pool
	activation Activator
	now        func() time.Time
	appender   audit.Appender
}

func NewService(pool *pgxpool.Pool, activation Activator, appenders ...audit.Appender) *Service {
	s := &Service{pool: pool, activation: activation, now: time.Now}
	if len(appenders) == 1 {
		s.appender = appenders[0]
	}
	return s
}
func validTarget(v *TargetGroup) bool {
	if v == nil {
		return true
	}
	return canonicalid.Valid(v.GroupID) && v.Revision > 0 && v.Revision <= math.MaxInt64
}

func validDeviceTarget(v *string) bool {
	if v == nil {
		return true
	}
	return canonicalID(*v)
}
func (s *Service) Create(ctx context.Context, session auth.Session, input CreateInput) (Set, error) {
	if s == nil || s.pool == nil || ctx == nil || input.Name == "" || !validTarget(input.TargetGroup) || !validDeviceTarget(input.TargetDeviceID) || (input.TargetGroup != nil && input.TargetDeviceID != nil) {
		return Set{}, ErrInvalidInput
	}
	if _, e := Parse(input.Source); e != nil {
		return Set{}, ErrInvalidInput
	}
	var result Set
	e := store.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		databaseNow, e := store.DatabaseNow(ctx, tx)
		if e != nil {
			return ErrUnavailable
		}
		actor, e := authorizeDraft(ctx, tx, session, databaseNow)
		if e != nil {
			return e
		}
		var e2 error
		result, e2 = s.insertTx(ctx, tx, actor, databaseNow, input)
		if e2 != nil {
			return e2
		}
		if session.AgentGrant != nil {
			if _, err := tx.Exec(ctx, "INSERT INTO api_agent_brewfile_creations(use_event_id,brewfile_id) VALUES($1,$2)", session.AgentGrant.UseID, result.ID); err != nil {
				return ErrUnavailable
			}
		}
		result.CurrentPolicyRevision, e2 = currentPolicyRevisionTx(ctx, tx, result)
		return e2
	})
	return result, e
}
func (s *Service) List(ctx context.Context, session auth.Session) ([]Set, error) {
	if s == nil || s.pool == nil || ctx == nil {
		return nil, ErrInvalidInput
	}
	out := []Set{}
	err := store.WithTx(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if err := authorizeOwnershipReadTx(ctx, tx, session); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT id,name,source,authoritative,target_group_id,target_group_revision,target_group_priority,target_device_id,compiled_policy_revision,created_at,updated_at,configuration_revision,
 CASE WHEN target_device_id IS NOT NULL THEN
   (SELECT coalesce(max(baseline_revision),0) FROM policy_scoped_activations WHERE selector_kind='device' AND endpoint_id=b.target_device_id)
 WHEN target_group_id IS NOT NULL THEN
   (SELECT coalesce(max(baseline_revision),0) FROM policy_scoped_activations WHERE selector_kind='group' AND group_id=b.target_group_id)
 ELSE (SELECT current_baseline_revision FROM policy_state WHERE singleton) END
 FROM brewfiles b ORDER BY created_at DESC,id DESC`)
		if err != nil {
			return ErrUnavailable
		}
		defer rows.Close()
		for rows.Next() {
			var head uint64
			set, err := scanSet(rows, &head)
			if err != nil {
				return err
			}
			set.CurrentPolicyRevision = head
			out = append(out, set)
		}
		if rows.Err() != nil {
			return ErrUnavailable
		}
		rows.Close()
		return attachBrewfileOwnership(ctx, tx, out)
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}
func (s *Service) History(ctx context.Context, session auth.Session, id string) ([]History, error) {
	if s == nil || s.pool == nil || ctx == nil || !canonicalID(id) {
		return nil, ErrInvalidInput
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, ErrUnavailable
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := authorizeOwnershipReadTx(ctx, tx, session); err != nil {
		return nil, err
	}
	rows, e := tx.Query(ctx, `SELECT history.endpoint_id,history.policy_revision,history.effective_revision,history.event,history.selector_kind,history.selector_group_id,history.recorded_at,
		projection.application_state,projection.reason,projection.occurred_at,projection.received_at
		FROM brewfile_execution_history AS history
		JOIN policy_application_state_projection AS projection
		  ON projection.endpoint_id=history.endpoint_id AND projection.effective_revision=history.effective_revision
		WHERE history.brewfile_id=$1 ORDER BY history.recorded_at DESC,history.endpoint_id`, id)
	if e != nil {
		return nil, ErrUnavailable
	}
	defer rows.Close()
	out := []History{}
	for rows.Next() {
		var endpointID pgtype.UUID
		var revision int64
		var effective int64
		var event, selector string
		var groupID pgtype.UUID
		var at, applicationAt, applicationSeenAt pgtype.Timestamptz
		var applicationState string
		var applicationReason pgtype.Text
		if rows.Scan(&endpointID, &revision, &effective, &event, &selector, &groupID, &at, &applicationState, &applicationReason, &applicationAt, &applicationSeenAt) != nil || !endpointID.Valid || revision < 1 || effective < 1 || event != "policy-delivered" || !at.Valid || !validApplicationState(applicationState) {
			return nil, ErrUnavailable
		}
		var reason *string
		if applicationReason.Valid {
			value := applicationReason.String
			reason = &value
		}
		out = append(out, History{EndpointID: uuid.UUID(endpointID.Bytes).String(), PolicyRevision: uint64(revision), EffectiveRevision: uint64(effective), Event: event, SelectorKind: selector, RecordedAt: at.Time.UTC(), ApplicationState: applicationState, ApplicationReason: reason, ApplicationAt: optionalTime(applicationAt), ApplicationSeenAt: optionalTime(applicationSeenAt)})
	}
	if rows.Err() != nil {
		return nil, ErrUnavailable
	}
	rows.Close()
	if err := tx.Commit(ctx); err != nil {
		return nil, ErrUnavailable
	}
	return out, nil
}

func validApplicationState(value string) bool {
	return value == "applied" || value == "refused" || value == "failed" || value == "unknown"
}

func optionalTime(value pgtype.Timestamptz) *time.Time {
	if !value.Valid {
		return nil
	}
	result := value.Time.UTC()
	return &result
}
func (s *Service) Activate(ctx context.Context, session auth.Session, input ActivateInput) (ActivationReceipt, error) {
	if s == nil || s.pool == nil || s.activation == nil || ctx == nil || !canonicalID(input.ID) || len(input.IdempotencyDigest) != sha256.Size || len(input.RequestFingerprint) != sha256.Size {
		return ActivationReceipt{}, ErrInvalidInput
	}
	var set Set
	var activated policy.ActivationReceipt
	e := store.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		databaseNow, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		actor, err := authorizeActivation(ctx, tx, session, databaseNow)
		if err != nil {
			return err
		}
		// Locate the selector without locking the Brewfile: apply locks groups
		// before Brewfiles, and scoped publication needs a group FK lock.
		locator, err := loadSet(ctx, tx, input.ID)
		if err != nil {
			return err
		}
		if locator.TargetGroup != nil {
			var groupID string
			if err := tx.QueryRow(ctx, `SELECT id::text FROM device_groups WHERE id=$1 FOR KEY SHARE`, locator.TargetGroup.GroupID).Scan(&groupID); err != nil {
				if errors.Is(err, pgx.ErrNoRows) {
					return policy.ErrActivationConflict
				}
				return ErrUnavailable
			}
		}
		// Serialize ownership with fleet apply's namespace row locks. The row
		// stays locked until publication and its compiled revision commit together.
		var id string
		if err := tx.QueryRow(ctx, `SELECT id::text FROM brewfiles WHERE id=$1 FOR UPDATE`, input.ID).Scan(&id); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return ErrUnavailable
		}
		if err := codeownership.RequireBrowserMutableTx(ctx, tx, "brewfile", uuid.MustParse(id)); err != nil {
			return err
		}
		set, err = loadSet(ctx, tx, id)
		if err != nil {
			return err
		}
		// The locator was unlocked. A concurrent selector edit may have moved
		// publication to a group we have not locked; refuse instead of acquiring
		// another group lock after the Brewfile and recreating the inversion.
		if !sameActivationTarget(locator, set) {
			return policy.ErrActivationConflict
		}
		_, authoring, err := CompilePublishedTx(ctx, tx, []Set{set})
		if err != nil {
			return err
		}
		// CompilePublishedTx holds policy_state until this transaction ends.
		// Scoped publishers share that lock, so the selector head cannot move
		// between this comparison and publication. Preserve receipt replay:
		// the policy service validates the stored fingerprint itself.
		if set.TargetGroup != nil || set.TargetDeviceID != nil {
			var replay bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM policy_activation_receipts WHERE idempotency_digest=$1)`, []byte(input.IdempotencyDigest)).Scan(&replay); err != nil {
				return ErrUnavailable
			}
			head, err := currentPolicyRevisionTx(ctx, tx, set)
			if err != nil {
				return err
			}
			if !replay && head != input.ExpectedRevision {
				return policy.ErrActivationConflict
			}
		}
		var request policy.ActivationRequest
		if session.AgentGrant != nil {
			request, err = policy.NewAgentActivationRequest(session, input.ExpectedRevision, input.IdempotencyDigest, input.RequestFingerprint, authoring)
		} else {
			request, err = policy.NewActivationRequest(actor.String(), session.ID, input.ExpectedRevision, input.IdempotencyDigest, input.RequestFingerprint, authoring)
		}
		if err != nil {
			return ErrInvalidInput
		}
		if set.TargetDeviceID != nil || set.TargetGroup != nil {
			var selector policy.Selector
			if set.TargetDeviceID != nil {
				selector = policy.Selector{Kind: policy.SelectorDevice, DeviceID: *set.TargetDeviceID}
			} else {
				selector = policy.Selector{Kind: policy.SelectorGroup, GroupID: set.TargetGroup.GroupID, GroupRevision: set.TargetGroup.Revision, GroupPriority: set.TargetGroup.Priority}
			}
			scoped, e := policy.NewScopedActivationRequest(request, selector)
			if e != nil {
				return ErrInvalidInput
			}
			activated, err = s.activation.ActivateScopedInTx(ctx, tx, scoped)
		} else {
			activated, err = s.activation.ActivateInTx(ctx, tx, request)
		}
		if err != nil {
			return err
		}
		if activated.Revision > math.MaxInt64 {
			return ErrUnavailable
		}
		set.CurrentPolicyRevision, err = currentPolicyRevisionTx(ctx, tx, set)
		if err != nil {
			return err
		}
		if activated.Status == policy.ActivationStatusReplayed {
			return nil
		}
		if err := s.RecordCompiledTx(ctx, tx, uuid.MustParse(set.ID), activated.Revision); err != nil {
			return err
		}
		now := s.now().UTC().Truncate(time.Second)
		revision := activated.Revision
		set.CompiledPolicyRevision = &revision
		set.UpdatedAt = now
		return nil
	})
	if e != nil {
		return ActivationReceipt{}, e
	}
	return ActivationReceipt{Brewfile: set, Policy: activated, History: []History{}}, nil
}

func sameActivationTarget(first, second Set) bool {
	if (first.TargetGroup == nil) != (second.TargetGroup == nil) || (first.TargetDeviceID == nil) != (second.TargetDeviceID == nil) {
		return false
	}
	if first.TargetGroup != nil && *first.TargetGroup != *second.TargetGroup {
		return false
	}
	return first.TargetDeviceID == nil || *first.TargetDeviceID == *second.TargetDeviceID
}

func emptyPayload() protocol.EffectivePolicyPayloadV2 {
	return protocol.EffectivePolicyPayloadV2{SchemaRevision: "brewmdm.effective-policy/v2", Formulae: protocol.EffectivePolicySectionV2{Admission: protocol.EffectivePolicyAdmissionV2Open, Allowed: []string{}, Required: []string{}, Prohibited: []string{}}, Casks: protocol.EffectivePolicySectionV2{Admission: protocol.EffectivePolicyAdmissionV2Open, Allowed: []string{}, Required: []string{}, Prohibited: []string{}}}
}
func canonicalID(v string) bool { return canonicalid.Valid(v) }

// authorizeDraft authorizes unpublished source edits, and is activation's first
// check: an agent grant may activate a Brewfile, and the policy service then
// rechecks the grant (or the browser session) in the activation transaction.
func authorizeDraft(ctx context.Context, tx pgx.Tx, session auth.Session, now time.Time) (uuid.UUID, error) {
	if session.AgentGrant == nil {
		return fresh(ctx, tx, session, authz.BrewfilesManage, now)
	}
	err := auth.RequireAgentGrant(ctx, tx, session, authz.BrewfilesManage, true)
	if errors.Is(err, auth.ErrSessionUnavailable) {
		return uuid.Nil, ErrForbidden
	}
	if err != nil {
		return uuid.Nil, ErrUnavailable
	}
	return canonicalid.Read(session.UserID)
}

// authorizeActivation is the Brewfile half of activation authority: the fresh
// browser session, or an admitted agent grant rechecked here and again by the
// policy service, which holds the signing authority.
func authorizeActivation(ctx context.Context, tx pgx.Tx, session auth.Session, now time.Time) (uuid.UUID, error) {
	return authorizeDraft(ctx, tx, session, now)
}

func fresh(ctx context.Context, tx pgx.Tx, session auth.Session, capability authz.Capability, now time.Time) (uuid.UUID, error) {
	user, e := canonicalid.Read(session.UserID)
	sid, se := canonicalid.Read(session.ID)
	if e != nil || se != nil || session.Scope != authz.GeneralSession {
		return uuid.Nil, ErrForbidden
	}
	if auth.RequireRoutineSessionCapability(ctx, tx, user, sid, now, capability) != nil {
		return uuid.Nil, ErrForbidden
	}
	return user, nil
}
func loadSet(ctx context.Context, tx pgx.Tx, id string) (Set, error) {
	return scanSet(tx.QueryRow(ctx, `SELECT id,name,source,authoritative,target_group_id,target_group_revision,target_group_priority,target_device_id,compiled_policy_revision,created_at,updated_at ,configuration_revision FROM brewfiles WHERE id=$1`, id))
}

type scanner interface{ Scan(...any) error }

func scanSet(row scanner, extra ...any) (Set, error) {
	var id, groupID, deviceID pgtype.UUID
	var name string
	var source []byte
	var authoritative bool
	var groupRevision, compiled pgtype.Int8
	var groupPriority pgtype.Int4
	var created, updated pgtype.Timestamptz
	var configuration int64
	e := row.Scan(append([]any{&id, &name, &source, &authoritative, &groupID, &groupRevision, &groupPriority, &deviceID, &compiled, &created, &updated, &configuration}, extra...)...)
	if errors.Is(e, pgx.ErrNoRows) {
		return Set{}, ErrNotFound
	}
	if e != nil || !id.Valid || name == "" || len(source) == 0 || groupID.Valid != groupRevision.Valid || groupID.Valid != groupPriority.Valid || (groupID.Valid && deviceID.Valid) || !created.Valid || !updated.Valid {
		return Set{}, ErrUnavailable
	}
	if configuration < 1 || configuration > 1<<53-1 {
		return Set{}, ErrUnavailable
	}
	out := Set{ConfigurationRevision: uint64(configuration), ID: uuid.UUID(id.Bytes).String(), Name: name, Source: string(source), Authoritative: authoritative, CreatedAt: created.Time.UTC(), UpdatedAt: updated.Time.UTC()}
	if groupID.Valid && groupRevision.Int64 > 0 {
		out.TargetGroup = &TargetGroup{GroupID: uuid.UUID(groupID.Bytes).String(), Revision: uint64(groupRevision.Int64), Priority: int(groupPriority.Int32)}
	} else if groupID.Valid {
		return Set{}, ErrUnavailable
	}
	if deviceID.Valid {
		value := uuid.UUID(deviceID.Bytes).String()
		out.TargetDeviceID = &value
	}
	if compiled.Valid && compiled.Int64 > 0 {
		v := uint64(compiled.Int64)
		out.CompiledPolicyRevision = &v
	} else if compiled.Valid {
		return Set{}, ErrUnavailable
	}
	return out, nil
}

// currentPolicyRevisionTx reads the publication head for this selector, not the
// Brewfile's historical compiled revision or an endpoint's inherited policy.
// Group activations supersede that group's prior revision/priority snapshot.
func currentPolicyRevisionTx(ctx context.Context, tx pgx.Tx, set Set) (uint64, error) {
	var revision int64
	var err error
	switch {
	case set.TargetDeviceID != nil:
		err = tx.QueryRow(ctx, `SELECT COALESCE(max(baseline_revision),0) FROM policy_scoped_activations WHERE selector_kind='device' AND endpoint_id=$1`, *set.TargetDeviceID).Scan(&revision)
	case set.TargetGroup != nil:
		err = tx.QueryRow(ctx, `SELECT COALESCE(max(baseline_revision),0) FROM policy_scoped_activations WHERE selector_kind='group' AND group_id=$1`, set.TargetGroup.GroupID).Scan(&revision)
	default:
		err = tx.QueryRow(ctx, `SELECT current_baseline_revision FROM policy_state WHERE singleton=true`).Scan(&revision)
	}
	if err != nil || revision < 0 {
		return 0, ErrUnavailable
	}
	return uint64(revision), nil
}
