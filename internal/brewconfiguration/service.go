// Package brewconfiguration owns immutable, targeted Homebrew configuration
// documents. The protocol validates vocabulary; the Mac policy narrows proxy addresses.
package brewconfiguration

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"math"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

var (
	ErrInvalidInput = errors.New("brew configuration input is invalid")
	ErrForbidden    = errors.New("brew configuration action is forbidden")
	ErrUnavailable  = errors.New("brew configuration service is unavailable")
)

type Set struct {
	ID          string       `json:"id"`
	Revision    uint64       `json:"revision"`
	TargetGroup *TargetGroup `json:"targetGroup"`
	Document    Document     `json:"document"`
	CreatedAt   time.Time    `json:"createdAt"`
}
type CreateInput struct {
	TargetGroup *TargetGroup
	Settings    []protocol.BrewConfigurationSettingV1
	Proxy       *protocol.BrewConfigurationProxyV3
}

// TargetGroup pins selection to an existing immutable membership revision.
type TargetGroup struct {
	GroupID  string `json:"groupId"`
	Revision uint64 `json:"revision"`
}
type EndpointState struct {
	EndpointID           string     `json:"endpointId"`
	Intended             *Document  `json:"intended"`
	AcknowledgedRevision *uint64    `json:"acknowledgedRevision"`
	AcknowledgedAt       *time.Time `json:"acknowledgedAt"`
	Effective            *Document  `json:"effective"`
	EffectiveAt          *time.Time `json:"effectiveAt"`
	Drifted              bool       `json:"drifted"`
	// Attestations is the configured state of HOMEBREW_VERIFY_ATTESTATIONS on
	// the device's effective document: configuration, never a verification.
	Attestations string `json:"attestations"`
}
type Service struct {
	pool *pgxpool.Pool
	now  func() time.Time
}

func NewService(pool *pgxpool.Pool) *Service { return &Service{pool: pool, now: time.Now} }

func validTarget(v *TargetGroup) bool {
	if v == nil {
		return true
	}
	return canonicalid.Valid(v.GroupID) && v.Revision > 0 && v.Revision <= math.MaxInt64
}

func (s *Service) Create(ctx context.Context, session auth.Session, input CreateInput) (Set, error) {
	if s == nil || s.pool == nil || ctx == nil || !validTarget(input.TargetGroup) {
		return Set{}, ErrInvalidInput
	}
	var result Set
	err := store.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		actor, err := fresh(ctx, tx, session, authz.BrewConfigurationManage, s.now().UTC())
		if err != nil {
			return err
		}
		var revision int64
		if err := tx.QueryRow(ctx, `UPDATE brew_configuration_state SET current_revision=current_revision+1 WHERE singleton=true RETURNING current_revision`).Scan(&revision); err != nil || revision <= 0 {
			return ErrUnavailable
		}
		now := s.now().UTC().Truncate(time.Second)
		document := Document{Revision: uint64(revision), IssuedAt: now.Format(time.RFC3339), Settings: input.Settings, Proxy: input.Proxy}
		raw, err := EncodeDocument(document)
		if err != nil {
			return ErrInvalidInput
		}
		if document, err = DecodeDocument(raw); err != nil {
			return ErrInvalidInput
		}
		id := uuid.New()
		var groupID any
		var groupRevision any
		if input.TargetGroup != nil {
			if input.TargetGroup.Revision > math.MaxInt64 {
				return ErrInvalidInput
			}
			groupID = input.TargetGroup.GroupID
			groupRevision = int64(input.TargetGroup.Revision)
		}
		digest := sha256.Sum256(raw)
		if input.TargetGroup != nil {
			var exists bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM device_group_revisions WHERE group_id=$1 AND revision=$2)`, groupID, groupRevision).Scan(&exists); err != nil || !exists {
				return ErrInvalidInput
			}
		}
		_, err = tx.Exec(ctx, `INSERT INTO brew_configuration_sets (id,revision,target_group_id,target_group_revision,canonical_document,document_digest,created_by_user_id,created_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`, id, revision, groupID, groupRevision, raw, digest[:], actor, now)
		if err != nil {
			return ErrUnavailable
		}
		if err := auth.RecordAgentResource(ctx, tx, id.String()); err != nil {
			return ErrUnavailable
		}
		result = Set{ID: id.String(), Revision: uint64(revision), TargetGroup: input.TargetGroup, Document: document, CreatedAt: now}
		return nil
	})
	if err != nil {
		return Set{}, err
	}
	return result, nil
}

func (s *Service) ResolveBrewConfiguration(ctx context.Context, endpointID string) ([]byte, error) {
	if s == nil || s.pool == nil || ctx == nil {
		return nil, ErrInvalidInput
	}
	id, err := canonicalid.Read(endpointID)
	if err != nil {
		return nil, ErrInvalidInput
	}
	var raw []byte
	err = s.pool.QueryRow(ctx, `SELECT c.canonical_document FROM brew_configuration_sets c WHERE c.target_group_id IS NULL OR EXISTS (SELECT 1 FROM device_group_memberships m WHERE m.group_id=c.target_group_id AND m.revision=c.target_group_revision AND m.endpoint_id=$1) ORDER BY (c.target_group_id IS NOT NULL) DESC,c.revision DESC LIMIT 1`, id).Scan(&raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return emptyDocument()
	}
	if err != nil {
		return nil, ErrUnavailable
	}
	if _, err := DecodeDocument(raw); err != nil {
		return nil, ErrUnavailable
	}
	return raw, nil
}

// emptyDocument is what a device is sent, at revision 0, when no configuration
// applies to it.
func emptyDocument() ([]byte, error) {
	return protocol.EncodeBrewConfigurationV1(protocol.BrewConfigurationV1{HashRevision: protocol.BrewConfigurationV1HashRevision, IssuedAt: time.Unix(0, 0).UTC().Format(time.RFC3339), Settings: []protocol.BrewConfigurationSettingV1{}})
}

const (
	clearAcknowledged = `UPDATE brew_configuration_endpoint_state SET acknowledged_revision=NULL,acknowledged_digest=NULL,acknowledged_at=NULL WHERE endpoint_id=$1`
	clearEffective    = `UPDATE brew_configuration_endpoint_state SET effective_revision=NULL,effective_document=NULL,effective_digest=NULL,effective_at=NULL WHERE endpoint_id=$1`
)

// confirmEmpty accepts a device's answer to the empty document and clears what
// it answered before. It refuses the answer once a configuration applies, so a
// late one cannot wipe a newer receipt.
func (s *Service) confirmEmpty(ctx context.Context, endpoint uuid.UUID, digest []byte, clearStatement string) error {
	empty, err := emptyDocument()
	if err != nil {
		return ErrUnavailable
	}
	if want := sha256.Sum256(empty); !bytes.Equal(want[:], digest) {
		return ErrInvalidInput
	}
	return store.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		// The row lock comes first: a receipt stored before it names a
		// configuration that the next read then sees.
		if _, err := tx.Exec(ctx, `SELECT 1 FROM brew_configuration_endpoint_state WHERE endpoint_id=$1 FOR UPDATE`, endpoint); err != nil {
			return ErrUnavailable
		}
		var applies bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM brew_configuration_sets c WHERE c.target_group_id IS NULL OR EXISTS(SELECT 1 FROM device_group_memberships m WHERE m.group_id=c.target_group_id AND m.revision=c.target_group_revision AND m.endpoint_id=$1))`, endpoint).Scan(&applies); err != nil {
			return ErrUnavailable
		}
		if applies {
			return ErrInvalidInput
		}
		if _, err := tx.Exec(ctx, clearStatement, endpoint); err != nil {
			return ErrUnavailable
		}
		return nil
	})
}

func (s *Service) List(ctx context.Context, session auth.Session) ([]Set, error) {
	if s == nil || s.pool == nil || ctx == nil {
		return nil, ErrInvalidInput
	}
	if err := s.authorize(ctx, session, authz.BrewConfigurationRead); err != nil {
		return nil, err
	}
	rows, err := s.pool.Query(ctx, `SELECT id,revision,target_group_id,target_group_revision,canonical_document,created_at FROM brew_configuration_sets ORDER BY revision DESC`)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer rows.Close()
	result := []Set{}
	for rows.Next() {
		var id pgtype.UUID
		var revision int64
		var groupID pgtype.UUID
		var groupRevision pgtype.Int8
		var raw []byte
		var created pgtype.Timestamptz
		if rows.Scan(&id, &revision, &groupID, &groupRevision, &raw, &created) != nil || !id.Valid || revision < 1 || !created.Valid || groupID.Valid != groupRevision.Valid {
			return nil, ErrUnavailable
		}
		if groupRevision.Valid && groupRevision.Int64 < 1 {
			return nil, ErrUnavailable
		}
		doc, e := DecodeDocument(raw)
		if e != nil {
			return nil, ErrUnavailable
		}
		value := Set{ID: uuid.UUID(id.Bytes).String(), Revision: uint64(revision), Document: doc, CreatedAt: created.Time.UTC()}
		if groupID.Valid {
			groupRevisionValue := uint64(groupRevision.Int64) //nolint:gosec // A positive int64 is exactly representable as uint64.
			value.TargetGroup = &TargetGroup{GroupID: uuid.UUID(groupID.Bytes).String(), Revision: groupRevisionValue}
		}
		result = append(result, value)
	}
	if rows.Err() != nil {
		return nil, ErrUnavailable
	}
	return result, nil
}

func (s *Service) Acknowledge(ctx context.Context, endpointID string, revision uint64, digest string) error {
	if s == nil || s.pool == nil || ctx == nil || revision > math.MaxInt64 {
		return ErrInvalidInput
	}
	id, err := canonicalid.Read(endpointID)
	if err != nil {
		return ErrInvalidInput
	}
	value, err := hex.DecodeString(digest)
	if err != nil || len(value) != sha256.Size {
		return ErrInvalidInput
	}
	if revision == 0 {
		return s.confirmEmpty(ctx, id, value, clearAcknowledged)
	}
	var intended []byte
	if err := s.pool.QueryRow(ctx, `SELECT canonical_document FROM brew_configuration_sets c WHERE c.revision=$1 AND (c.target_group_id IS NULL OR EXISTS(SELECT 1 FROM device_group_memberships m WHERE m.group_id=c.target_group_id AND m.revision=c.target_group_revision AND m.endpoint_id=$2))`, int64(revision), id).Scan(&intended); err != nil {
		return ErrInvalidInput
	}
	want := sha256.Sum256(intended)
	if string(want[:]) != string(value) {
		return ErrInvalidInput
	}
	_, err = s.pool.Exec(ctx, `INSERT INTO brew_configuration_endpoint_state(endpoint_id,acknowledged_revision,acknowledged_digest,acknowledged_at) VALUES($1,$2,$3,clock_timestamp()) ON CONFLICT(endpoint_id) DO UPDATE SET acknowledged_revision=EXCLUDED.acknowledged_revision,acknowledged_digest=EXCLUDED.acknowledged_digest,acknowledged_at=EXCLUDED.acknowledged_at`, id, int64(revision), value)
	if err != nil {
		return ErrUnavailable
	}
	return nil
}

func (s *Service) ReportEffective(ctx context.Context, endpointID string, document Document) error {
	if s == nil || s.pool == nil || ctx == nil || document.Revision > math.MaxInt64 {
		return ErrInvalidInput
	}
	id, err := canonicalid.Read(endpointID)
	if err != nil {
		return ErrInvalidInput
	}
	raw, err := EncodeDocument(document)
	if err != nil {
		return ErrInvalidInput
	}
	digest := sha256.Sum256(raw)
	if document.Revision == 0 {
		return s.confirmEmpty(ctx, id, digest[:], clearEffective)
	}
	_, err = s.pool.Exec(ctx, `INSERT INTO brew_configuration_endpoint_state(endpoint_id,effective_revision,effective_document,effective_digest,effective_at) VALUES($1,$2,$3,$4,clock_timestamp()) ON CONFLICT(endpoint_id) DO UPDATE SET effective_revision=EXCLUDED.effective_revision,effective_document=EXCLUDED.effective_document,effective_digest=EXCLUDED.effective_digest,effective_at=EXCLUDED.effective_at`, id, int64(document.Revision), raw, digest[:])
	if err != nil {
		return ErrUnavailable
	}
	return nil
}

func (s *Service) EndpointStates(ctx context.Context, session auth.Session) ([]EndpointState, error) {
	if s == nil || s.pool == nil || ctx == nil {
		return nil, ErrInvalidInput
	}
	if err := s.authorize(ctx, session, authz.BrewConfigurationRead); err != nil {
		return nil, err
	}
	rows, err := s.pool.Query(ctx, `SELECT e.id, i.canonical_document, st.acknowledged_revision,st.acknowledged_at,st.effective_document,st.effective_at FROM managed_endpoints e LEFT JOIN LATERAL (SELECT canonical_document FROM brew_configuration_sets c WHERE c.target_group_id IS NULL OR EXISTS(SELECT 1 FROM device_group_memberships m WHERE m.group_id=c.target_group_id AND m.revision=c.target_group_revision AND m.endpoint_id=e.id) ORDER BY (c.target_group_id IS NOT NULL) DESC,c.revision DESC LIMIT 1) i ON true LEFT JOIN brew_configuration_endpoint_state st ON st.endpoint_id=e.id ORDER BY e.id`)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer rows.Close()
	result := []EndpointState{}
	for rows.Next() {
		var id pgtype.UUID
		var intended, effective []byte
		var ack pgtype.Int8
		var ackAt, effectiveAt pgtype.Timestamptz
		if rows.Scan(&id, &intended, &ack, &ackAt, &effective, &effectiveAt) != nil || !id.Valid {
			return nil, ErrUnavailable
		}
		state := EndpointState{EndpointID: uuid.UUID(id.Bytes).String()}
		if len(intended) > 0 {
			d, e := DecodeDocument(intended)
			if e != nil {
				return nil, ErrUnavailable
			}
			state.Intended = &d
		}
		if ack.Valid {
			if ack.Int64 < 1 {
				return nil, ErrUnavailable
			}
			v := uint64(ack.Int64)
			state.AcknowledgedRevision = &v
		}
		if ackAt.Valid {
			v := ackAt.Time.UTC()
			state.AcknowledgedAt = &v
		}
		if len(effective) > 0 {
			d, e := DecodeDocument(effective)
			if e != nil {
				return nil, ErrUnavailable
			}
			state.Effective = &d
		}
		if effectiveAt.Valid {
			v := effectiveAt.Time.UTC()
			state.EffectiveAt = &v
		}
		state.Drifted = drifted(state.Intended, state.Effective)
		state.Attestations = AttestationPosture(state.Effective)
		result = append(result, state)
	}
	if rows.Err() != nil {
		return nil, ErrUnavailable
	}
	return result, nil
}

func drifted(intended, effective *Document) bool {
	if intended == nil {
		return false
	}
	if effective == nil || intended.Revision != effective.Revision {
		return true
	}
	// Compare applied values, including the proxy, independently of issue time.
	applied := *effective
	applied.IssuedAt = intended.IssuedAt
	want, err := EncodeDocument(*intended)
	if err != nil {
		return true
	}
	got, err := EncodeDocument(applied)
	return err != nil || !bytes.Equal(want, got)
}

func (s *Service) authorize(ctx context.Context, session auth.Session, capability authz.Capability) error {
	return store.WithTx(ctx, s.pool, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error { _, e := current(ctx, tx, session, capability, s.now().UTC()); return e })
}
func current(ctx context.Context, tx pgx.Tx, session auth.Session, capability authz.Capability, now time.Time) (uuid.UUID, error) {
	if err := auth.RequireActorCapabilityRead(ctx, tx, session, now, capability); err != nil {
		return uuid.Nil, ErrForbidden
	}
	return canonicalid.Read(session.UserID)
}
func fresh(ctx context.Context, tx pgx.Tx, session auth.Session, capability authz.Capability, now time.Time) (uuid.UUID, error) {
	if session.AgentGrant != nil {
		if err := auth.RequireAgentGrant(ctx, tx, session, capability, true); err != nil {
			if errors.Is(err, auth.ErrSessionUnavailable) {
				return uuid.Nil, ErrForbidden
			}
			return uuid.Nil, ErrUnavailable
		}
		return canonicalid.Read(session.UserID)
	}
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
