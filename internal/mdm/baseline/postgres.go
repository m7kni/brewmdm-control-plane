package baseline

import (
	"context"
	"errors"
	"math"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmbaselinedb"
)

// Capabilities. Tenant binding revisions hold private values, so saving and
// reading one needs the fresh Owner-only endpoint-secret custody capability;
// saving one also needs a fresh native Owner session (authorizeSave).
// The deterministic export, diff and revision list are configuration exports,
// which the Owner and Admin fleet-config export capability already names.
const (
	bindingCapability = authz.EndpointSecretsManage
	exportCapability  = authz.FleetConfigExport
)

// PostgresRepository is the Repository over the application pool.
type PostgresRepository struct{ pool *pgxpool.Pool }

// NewPostgresRepository builds the repository. A nil pool is refused on use.
func NewPostgresRepository(pool *pgxpool.Pool) *PostgresRepository {
	return &PostgresRepository{pool: pool}
}

var _ Repository = (*PostgresRepository)(nil)

func (p *PostgresRepository) usable() bool { return p != nil && p.pool != nil }

func pgUUID(value uuid.UUID) pgtype.UUID { return pgtype.UUID{Bytes: value, Valid: true} }

// authorize resolves the session's database-held capability inside tx. Only
// row identities participate; nothing browser-projected does.
func authorize(ctx context.Context, tx pgx.Tx, session auth.Session, capability authz.Capability, fresh bool) (uuid.UUID, time.Time, error) {
	if session.AgentGrant != nil && !fresh {
		if err := auth.RequireAgentGrant(ctx, tx, session, capability, false); err != nil {
			if errors.Is(err, auth.ErrSessionUnavailable) {
				return uuid.Nil, time.Time{}, ErrForbidden
			}
			return uuid.Nil, time.Time{}, ErrUnavailable
		}
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return uuid.Nil, time.Time{}, ErrUnavailable
		}
		return uuid.MustParse(session.UserID), now, nil
	}
	actor, actorErr := canonicalid.Read(session.UserID)
	sessionID, sessionErr := canonicalid.Read(session.ID)
	if session.Scope != auth.GeneralSession || actorErr != nil || sessionErr != nil {
		return uuid.Nil, time.Time{}, ErrForbidden
	}
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return uuid.Nil, time.Time{}, ErrUnavailable
	}
	if fresh {
		err = auth.RequireFreshSessionCapability(ctx, tx, actor, sessionID, now, capability)
	} else {
		err = auth.RequireSessionCapabilityRead(ctx, tx, actor, sessionID, now, capability)
	}
	if errors.Is(err, auth.ErrSessionUnavailable) {
		return uuid.Nil, time.Time{}, ErrForbidden
	}
	if err != nil {
		return uuid.Nil, time.Time{}, ErrUnavailable
	}
	return actor, now, nil
}

// authorizeSave is the binding write authority: a fresh native Owner session
// (the exact active native Owner credential that minted it) plus fresh
// endpoint-secrets.manage. The native predicate runs first because it takes
// the principal's row locks for update; the capability check then reads under
// the same locks.
func authorizeSave(ctx context.Context, tx pgx.Tx, session auth.Session) (uuid.UUID, time.Time, error) {
	if session.AgentGrant != nil {
		err := auth.RequireAgentGrant(ctx, tx, session, bindingCapability, true)
		if errors.Is(err, auth.ErrSessionUnavailable) {
			return uuid.Nil, time.Time{}, ErrForbidden
		}
		if err != nil {
			return uuid.Nil, time.Time{}, ErrUnavailable
		}
		now, err := store.DatabaseNow(ctx, tx)
		return uuid.MustParse(session.UserID), now, err
	}
	actor, actorErr := canonicalid.Read(session.UserID)
	sessionID, sessionErr := canonicalid.Read(session.ID)
	if session.Scope != auth.GeneralSession || actorErr != nil || sessionErr != nil {
		return uuid.Nil, time.Time{}, ErrForbidden
	}
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return uuid.Nil, time.Time{}, ErrUnavailable
	}
	if auth.RequireFreshNativeOwnerSession(ctx, tx, actor, sessionID, now) != nil {
		return uuid.Nil, time.Time{}, ErrForbidden
	}
	return authorize(ctx, tx, session, bindingCapability, true)
}

// record appends the central audit fact for event, in tx, as actor. An event
// with no name is authorised but not audited.
func record(ctx context.Context, tx pgx.Tx, actor uuid.UUID, event AuditEvent) error {
	if event.Name == "" {
		return nil
	}
	var entry audit.Entry
	var err error
	switch event.Name {
	case AuditBindingSaved:
		entry, err = audit.NewMDMBaselineBindingEvent(audit.MDMBaselineBindingSaved, actor.String(), event.BindingRevision)
	case AuditBindingRead:
		entry, err = audit.NewMDMBaselineBindingEvent(audit.MDMBaselineBindingRead, actor.String(), event.BindingRevision)
	case AuditExportServed:
		entry, err = audit.NewMDMBaselineExportEvent(actor.String(), event.ManifestRevision, string(event.Template), int64(event.ResponseBytes))
	case AuditDiffServed:
		entry, err = audit.NewMDMBaselineDiffEvent(actor.String(), event.ManifestRevision, event.ToRevision, int64(event.ResponseBytes))
	default:
		err = ErrUnavailable
	}
	if err != nil || audit.NewPostgresAppender().Append(ctx, tx, entry) != nil {
		return ErrUnavailable
	}
	return nil
}

// saveAttempts bounds how often a concurrent save may move the next revision
// number between sealing and insertion before the save gives up.
const saveAttempts = 8

var errRevisionMoved = errors.New("baseline binding revision moved")

// SaveBinding implements Repository. The binding is sealed outside every
// transaction, so key custody never runs while a pooled connection or the
// revision lock is held. A short transaction first authorises and reads the
// next revision number; the sealed row is then inserted only if that number is
// still next once the revision lock is held, otherwise it is sealed again.
func (p *PostgresRepository) SaveBinding(ctx context.Context, session auth.Session, seal func(int64, uuid.UUID) (SealedBinding, int, int, error)) (BindingSummary, error) {
	if !p.usable() || seal == nil {
		return BindingSummary{}, ErrUnavailable
	}
	for range saveAttempts {
		var expected int64
		if err := store.WithTx(ctx, p.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
			if _, _, err := authorizeSave(ctx, tx, session); err != nil {
				return err
			}
			next, err := mdmbaselinedb.New(tx).NextBaselineBindingRevision(ctx)
			if err != nil {
				return ErrUnavailable
			}
			expected = next
			return nil
		}); err != nil {
			return BindingSummary{}, err
		}
		id := uuid.New()
		sealed, values, grants, err := seal(expected, id)
		if err != nil {
			return BindingSummary{}, err
		}
		summary, err := p.insertBinding(ctx, session, expected, id, sealed, values, grants)
		if errors.Is(err, errRevisionMoved) {
			continue
		}
		return summary, err
	}
	return BindingSummary{}, ErrUnavailable
}

func (p *PostgresRepository) insertBinding(ctx context.Context, session auth.Session, expected int64, id uuid.UUID, sealed SealedBinding, values, grants int) (BindingSummary, error) {
	var summary BindingSummary
	err := store.WithTx(ctx, p.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		actor, now, err := authorizeSave(ctx, tx, session)
		if err != nil {
			return err
		}
		queries := mdmbaselinedb.New(tx)
		if queries.LockBaselineBindingRevisions(ctx) != nil {
			return ErrUnavailable
		}
		revision, err := queries.NextBaselineBindingRevision(ctx)
		if err != nil {
			return ErrUnavailable
		}
		if revision != expected {
			return errRevisionMoved
		}
		row, err := queries.InsertBaselineBindingRevision(ctx, mdmbaselinedb.InsertBaselineBindingRevisionParams{
			ID: pgUUID(id), Revision: revision, DekGeneration: int32(sealed.DEKGeneration), AadVersion: int16(sealed.AADVersion), // #nosec G115 -- the table checks both equal 1.
			Nonce: sealed.Nonce, Ciphertext: sealed.Ciphertext, Tag: sealed.Tag,
			ValueCount: int32(values), GrantCount: int32(grants), // #nosec G115 -- bounded by MaxBindingValues and MaxBindingGrants.
			CreatedByUserID: pgUUID(actor), CreatedAt: pgtype.Timestamptz{Time: now, Valid: true},
		})
		if err != nil || !row.CreatedAt.Valid {
			return ErrUnavailable
		}
		summary = BindingSummary{Revision: row.Revision, Values: int(row.ValueCount), Grants: int(row.GrantCount), CreatedAt: row.CreatedAt.Time.UTC()}
		if err := record(ctx, tx, actor, AuditEvent{Name: AuditBindingSaved, BindingRevision: row.Revision}); err != nil {
			return err
		}
		if session.AgentGrant != nil {
			_, _, err := authorizeSave(ctx, tx, session)
			return err
		}
		return nil
	})
	if err != nil {
		return BindingSummary{}, err
	}
	return summary, nil
}

// ReadBinding implements Repository.
func (p *PostgresRepository) ReadBinding(ctx context.Context, session auth.Session, revision int64) (StoredBinding, error) {
	if !p.usable() {
		return StoredBinding{}, ErrUnavailable
	}
	var stored StoredBinding
	err := store.WithTx(ctx, p.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		actor, _, err := authorize(ctx, tx, session, bindingCapability, true)
		if err != nil {
			return err
		}
		row, err := mdmbaselinedb.New(tx).GetBaselineBindingRevisionSealed(ctx, revision)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrBindingNotFound
		}
		if err != nil || !row.ID.Valid || !row.CreatedAt.Valid || row.DekGeneration < 0 || row.AadVersion < 0 {
			return ErrUnavailable
		}
		stored = StoredBinding{
			ID:      uuid.UUID(row.ID.Bytes).String(),
			Summary: BindingSummary{Revision: row.Revision, Values: int(row.ValueCount), Grants: int(row.GrantCount), CreatedAt: row.CreatedAt.Time.UTC()},
			Sealed:  SealedBinding{DEKGeneration: uint32(row.DekGeneration), AADVersion: uint16(row.AadVersion), Nonce: row.Nonce, Ciphertext: row.Ciphertext, Tag: row.Tag}, // #nosec G115 -- both checked non-negative above.
		}
		return record(ctx, tx, actor, AuditEvent{Name: AuditBindingRead, BindingRevision: row.Revision})
	})
	if err != nil {
		return StoredBinding{}, err
	}
	return stored, nil
}

// ListBindings implements Repository.
func (p *PostgresRepository) ListBindings(ctx context.Context, session auth.Session, after int64, limit int) ([]BindingSummary, error) {
	if !p.usable() || limit < 1 || limit > math.MaxInt32 {
		return nil, ErrUnavailable
	}
	var summaries []BindingSummary
	err := store.WithTx(ctx, p.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if _, _, err := authorize(ctx, tx, session, bindingCapability, false); err != nil {
			return err
		}
		rows, err := mdmbaselinedb.New(tx).ListBaselineBindingRevisions(ctx, mdmbaselinedb.ListBaselineBindingRevisionsParams{After: after, PageLimit: int32(limit)}) // #nosec G115 -- limit is checked against MaxInt32 above.
		if err != nil {
			return ErrUnavailable
		}
		for _, row := range rows {
			if !row.CreatedAt.Valid {
				return ErrUnavailable
			}
			summaries = append(summaries, BindingSummary{Revision: row.Revision, Values: int(row.ValueCount), Grants: int(row.GrantCount), CreatedAt: row.CreatedAt.Time.UTC()})
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return summaries, nil
}

// Serve implements Repository.
func (p *PostgresRepository) Serve(ctx context.Context, session auth.Session, event func(int) AuditEvent, produce func() ([]byte, error)) ([]byte, error) {
	if !p.usable() || event == nil || produce == nil {
		return nil, ErrUnavailable
	}
	var body []byte
	err := store.WithTx(ctx, p.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		actor, _, err := authorize(ctx, tx, session, exportCapability, false)
		if err != nil {
			return err
		}
		produced, err := produce()
		if err != nil {
			return err
		}
		if err := record(ctx, tx, actor, event(len(produced))); err != nil {
			return err
		}
		body = produced
		return nil
	})
	if err != nil {
		return nil, err
	}
	return body, nil
}
