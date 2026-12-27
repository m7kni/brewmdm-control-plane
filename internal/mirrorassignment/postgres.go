package mirrorassignment

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math"
	"sort"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/deviceauthority"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mirrorassignmentdb"
)

// PostgresRepository binds every report mutation to the transaction that locks
// the concrete instance, endpoint, key, and session authority.
type PostgresRepository struct{ pool *pgxpool.Pool }

func NewPostgresRepository(pool *pgxpool.Pool) *PostgresRepository {
	return &PostgresRepository{pool: pool}
}

func (repository *PostgresRepository) WithinTransaction(ctx context.Context, operation func(Transaction) error) error {
	if repository == nil || repository.pool == nil || ctx == nil {
		return ErrUnavailable
	}
	return store.WithTx(ctx, repository.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		return operation(&postgresTransaction{tx: tx, queries: mirrorassignmentdb.New(tx)})
	})
}

type postgresTransaction struct {
	tx      pgx.Tx
	queries *mirrorassignmentdb.Queries
}

func (tx *postgresTransaction) lockPublicationOrder(ctx context.Context) error {
	if _, err := tx.tx.Exec(ctx, `SELECT pg_advisory_xact_lock(4829066754180114286)`); err != nil {
		return fmt.Errorf("lock mirror assignment publication order: %w: %w", err, ErrUnavailable)
	}
	return nil
}

func (tx *postgresTransaction) AuthorizeOwner(ctx context.Context, session auth.Session) (string, error) {
	if tx != nil && tx.tx != nil && session.AgentGrant != nil {
		if _, err := canonicalid.Read(session.UserID); err != nil {
			return "", ErrUnauthorized
		}
		// An admitted agent grant: the exact use, its credential and the issuing
		// Owner are rechecked and locked in this transaction.
		if err := auth.RequireAgentGrant(ctx, tx.tx, session, authz.PolicyActivate, true); err != nil {
			if errors.Is(err, auth.ErrSessionUnavailable) {
				return "", ErrUnauthorized
			}
			return "", ErrUnavailable
		}
		return session.UserID, nil
	}
	userID, userErr := canonicalid.Read(session.UserID)
	sessionID, sessionErr := canonicalid.Read(session.ID)
	if tx == nil || tx.tx == nil || userErr != nil || sessionErr != nil || session.Scope != auth.GeneralSession {
		return "", ErrUnauthorized
	}
	now, err := store.DatabaseNow(ctx, tx.tx)
	if err != nil {
		return "", ErrUnavailable
	}
	if err := auth.RequireRoutineSessionCapability(ctx, tx.tx, userID, sessionID, now, authz.PolicyActivate); err != nil {
		return "", ErrUnauthorized
	}
	return userID.String(), nil
}

func (tx *postgresTransaction) PublishAssignment(ctx context.Context, publication Publication) error {
	instanceID, instanceErr := canonicalid.Read(publication.InstanceID)
	assignmentID, assignmentErr := canonicalid.Read(publication.Assignment.ID)
	planID, planErr := canonicalid.Read(publication.MaterialisationPlanID)
	ownerID, ownerErr := canonicalid.Read(publication.CreatedByOwnerUserID)
	if tx == nil || tx.queries == nil || instanceErr != nil || assignmentErr != nil || planErr != nil || ownerErr != nil || publication.Assignment.Revision == 0 || publication.Assignment.Revision > math.MaxInt64 || len(publication.Assignment.Raw) == 0 || len(publication.EndpointIDs) == 0 || len(publication.IdempotencyDigest) != 32 || len(publication.RequestFingerprint) != 32 {
		return ErrInvalidInput
	}
	if err := tx.lockPublicationOrder(ctx); err != nil {
		return err
	}
	storedInstance, err := tx.queries.GetMirrorAssignmentInstance(ctx)
	if err != nil || !storedInstance.Valid {
		return ErrUnavailable
	}
	if uuid.UUID(storedInstance.Bytes) != instanceID {
		return ErrUnauthorized
	}
	receipt, err := tx.queries.GetMirrorAssignmentPublicationReceipt(ctx, publication.IdempotencyDigest)
	if err == nil {
		if !receipt.AssignmentID.Valid || !receipt.ActorOwnerUserID.Valid || !bytes.Equal(receipt.RequestFingerprint, publication.RequestFingerprint) || uuid.UUID(receipt.AssignmentID.Bytes) != assignmentID || uuid.UUID(receipt.ActorOwnerUserID.Bytes) != ownerID {
			return ErrConflict
		}
		return nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("read mirror assignment publication receipt: %w: %w", err, ErrUnavailable)
	}
	var highestRevision int64
	if err := tx.tx.QueryRow(ctx, `SELECT COALESCE(MAX(assignment_revision),0) FROM mirror_assignments`).Scan(&highestRevision); err != nil {
		return ErrUnavailable
	}
	if int64(publication.Assignment.Revision) <= highestRevision {
		return ErrConflict
	}
	endpointIDs := make([]uuid.UUID, 0, len(publication.EndpointIDs))
	for _, endpointValue := range publication.EndpointIDs {
		endpointID, parseErr := canonicalid.Read(endpointValue)
		if parseErr != nil {
			return ErrInvalidInput
		}
		endpointIDs = append(endpointIDs, endpointID)
	}
	sort.Slice(endpointIDs, func(left, right int) bool { return endpointIDs[left].String() < endpointIDs[right].String() })
	for _, endpointID := range endpointIDs {
		var locked pgtype.UUID
		if err := tx.tx.QueryRow(ctx, `SELECT id FROM managed_endpoints WHERE id=$1 AND status='active' FOR UPDATE`, endpointID).Scan(&locked); err != nil || !locked.Valid || uuid.UUID(locked.Bytes) != endpointID {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrInvalidInput
			}
			return ErrUnavailable
		}
	}
	err = tx.queries.InsertMirrorAssignment(ctx, mirrorassignmentdb.InsertMirrorAssignmentParams{
		AssignmentID: pgconv.UUID(assignmentID), InstanceID: pgconv.UUID(instanceID), AssignmentRevision: int64(publication.Assignment.Revision),
		MaterialisationPlanID: pgconv.UUID(planID), MaterialisationPlanDigest: publication.MaterialisationDigest,
		AssignmentRaw: publication.Assignment.Raw, AssignmentDigest: publication.Assignment.Digest, CreatedByOwnerUserID: pgconv.UUID(ownerID),
	})
	if err != nil {
		var postgresError *pgconn.PgError
		if errors.As(err, &postgresError) && postgresError.Code == "23505" {
			return ErrConflict
		}
		return ErrUnavailable
	}
	for _, endpointID := range endpointIDs {
		rows, insertErr := tx.queries.InsertMirrorAssignmentTarget(ctx, mirrorassignmentdb.InsertMirrorAssignmentTargetParams{AssignmentID: pgconv.UUID(assignmentID), EndpointID: pgconv.UUID(endpointID)})
		if insertErr != nil || rows != 1 {
			return ErrInvalidInput
		}
		if err := tx.queries.UpsertMirrorAssignmentEndpointState(ctx, mirrorassignmentdb.UpsertMirrorAssignmentEndpointStateParams{
			EndpointID: pgconv.UUID(endpointID), AssignmentID: pgconv.UUID(assignmentID), AssignmentRevision: int64(publication.Assignment.Revision), AssignmentDigest: publication.Assignment.Digest,
		}); err != nil {
			return ErrUnavailable
		}
	}
	entry, err := audit.NewHomebrewMirrorAssignmentPublished(ownerID.String(), assignmentID.String())
	if err != nil {
		return ErrInvalidInput
	}
	if err := audit.NewPostgresAppender().Append(ctx, tx.tx, entry); err != nil {
		return fmt.Errorf("append mirror assignment audit: %w: %w", err, ErrUnavailable)
	}
	if err := tx.queries.InsertMirrorAssignmentPublicationReceipt(ctx, mirrorassignmentdb.InsertMirrorAssignmentPublicationReceiptParams{
		IdempotencyDigest: publication.IdempotencyDigest, RequestFingerprint: publication.RequestFingerprint,
		AssignmentID: pgconv.UUID(assignmentID), ActorOwnerUserID: pgconv.UUID(ownerID),
	}); err != nil {
		var postgresError *pgconn.PgError
		if errors.As(err, &postgresError) && postgresError.Code == "23505" {
			return ErrConflict
		}
		return fmt.Errorf("insert mirror assignment publication receipt: %w: %w", err, ErrUnavailable)
	}
	if err := auth.RecordAgentResource(ctx, tx.tx, assignmentID.String()); err != nil {
		return ErrUnavailable
	}
	return nil
}

func (tx *postgresTransaction) AuthorizeAgent(ctx context.Context, token []byte) (AgentAuthority, error) {
	if tx == nil || tx.queries == nil || len(token) != 32 {
		return AgentAuthority{}, ErrUnauthorized
	}
	locked, err := deviceauthority.ResolveActiveSession(ctx, tx.tx, endpoint.SessionTokenDigest(token))
	if errors.Is(err, deviceauthority.ErrUnauthorized) {
		return AgentAuthority{}, ErrUnauthorized
	}
	if err != nil {
		return AgentAuthority{}, ErrUnavailable
	}
	var instanceID uuid.UUID
	if err := tx.tx.QueryRow(ctx, `SELECT instance_id FROM brewmdm_instance_identity WHERE singleton`).Scan(&instanceID); err != nil || instanceID == uuid.Nil {
		return AgentAuthority{}, ErrUnavailable
	}
	return AgentAuthority{InstanceID: instanceID.String(), EndpointID: locked.DeviceID, KeyID: locked.KeyID}, nil
}

func (tx *postgresTransaction) CurrentAssignment(ctx context.Context, endpointID string) (StoredAssignment, error) {
	endpoint, err := canonicalid.Read(endpointID)
	if err != nil {
		return StoredAssignment{}, ErrInvalidInput
	}
	row, err := tx.queries.GetCurrentMirrorAssignmentForEndpoint(ctx, pgconv.UUID(endpoint))
	if errors.Is(err, pgx.ErrNoRows) {
		return StoredAssignment{}, ErrNoCurrentAssignment
	}
	if err != nil || !row.AssignmentID.Valid || row.AssignmentRevision < 1 {
		return StoredAssignment{}, ErrUnavailable
	}
	return StoredAssignment{Raw: append([]byte(nil), row.AssignmentRaw...), Digest: row.AssignmentDigest, ID: uuid.UUID(row.AssignmentID.Bytes).String(), Revision: uint64(row.AssignmentRevision)}, nil
}

func (tx *postgresTransaction) Assignment(ctx context.Context, endpointID, assignmentID string, revision uint64) (StoredAssignment, error) {
	endpoint, endpointErr := canonicalid.Read(endpointID)
	assignment, assignmentErr := canonicalid.Read(assignmentID)
	if endpointErr != nil || assignmentErr != nil || revision == 0 || revision > math.MaxInt64 {
		return StoredAssignment{}, ErrInvalidInput
	}
	row, err := tx.queries.GetMirrorAssignmentForEndpoint(ctx, mirrorassignmentdb.GetMirrorAssignmentForEndpointParams{EndpointID: pgconv.UUID(endpoint), AssignmentID: pgconv.UUID(assignment), AssignmentRevision: int64(revision)})
	if errors.Is(err, pgx.ErrNoRows) {
		return StoredAssignment{}, ErrUnauthorized
	}
	if err != nil || !row.AssignmentID.Valid || row.AssignmentRevision < 1 {
		return StoredAssignment{}, ErrUnavailable
	}
	return StoredAssignment{Raw: append([]byte(nil), row.AssignmentRaw...), Digest: row.AssignmentDigest, ID: uuid.UUID(row.AssignmentID.Bytes).String(), Revision: uint64(row.AssignmentRevision)}, nil
}

func (tx *postgresTransaction) Event(ctx context.Context, eventID string) (StoredEvent, bool, error) {
	event, eventErr := canonicalid.Read(eventID)
	if eventErr != nil {
		return StoredEvent{}, false, ErrInvalidInput
	}
	row, err := tx.queries.GetMirrorAssignmentEvent(ctx, pgconv.UUID(event))
	if errors.Is(err, pgx.ErrNoRows) {
		return StoredEvent{}, false, nil
	}
	if err != nil || !row.EndpointID.Valid {
		return StoredEvent{}, false, ErrUnavailable
	}
	if !row.InstanceID.Valid {
		return StoredEvent{}, false, ErrUnavailable
	}
	return StoredEvent{InstanceID: uuid.UUID(row.InstanceID.Bytes).String(), EndpointID: uuid.UUID(row.EndpointID.Bytes).String(), Kind: row.EventKind, ID: eventID, Raw: append([]byte(nil), row.EventRaw...)}, true, nil
}

func (tx *postgresTransaction) RememberEvent(ctx context.Context, event StoredEvent) error {
	instance, instanceErr := canonicalid.Read(event.InstanceID)
	endpoint, endpointErr := canonicalid.Read(event.EndpointID)
	id, idErr := canonicalid.Read(event.ID)
	if instanceErr != nil || endpointErr != nil || idErr != nil || (event.Kind != "receipt" && event.Kind != "effective") || len(event.Raw) == 0 {
		return ErrInvalidInput
	}
	if err := tx.queries.InsertMirrorAssignmentEvent(ctx, mirrorassignmentdb.InsertMirrorAssignmentEventParams{InstanceID: pgconv.UUID(instance), EndpointID: pgconv.UUID(endpoint), EventKind: event.Kind, EventID: pgconv.UUID(id), EventRaw: event.Raw}); err != nil {
		var postgresError *pgconn.PgError
		if errors.As(err, &postgresError) && postgresError.Code == "23505" {
			return ErrConflict
		}
		return ErrUnavailable
	}
	return nil
}

func (tx *postgresTransaction) EndpointState(ctx context.Context, endpointID string, initial StoredAssignment) (EndpointState, error) {
	endpoint, endpointErr := canonicalid.Read(endpointID)
	assignment, assignmentErr := canonicalid.Read(initial.ID)
	if endpointErr != nil || assignmentErr != nil || initial.Revision == 0 || initial.Revision > math.MaxInt64 {
		return EndpointState{}, ErrInvalidInput
	}
	if err := tx.queries.EnsureMirrorAssignmentEndpointState(ctx, mirrorassignmentdb.EnsureMirrorAssignmentEndpointStateParams{EndpointID: pgconv.UUID(endpoint), AssignmentID: pgconv.UUID(assignment), AssignmentRevision: int64(initial.Revision), AssignmentDigest: initial.Digest}); err != nil {
		return EndpointState{}, ErrUnavailable
	}
	row, err := tx.queries.LockMirrorAssignmentEndpointState(ctx, pgconv.UUID(endpoint))
	if err != nil || !row.EndpointID.Valid || !row.HighestAssignmentID.Valid || row.HighestAssignmentRevision < 1 {
		return EndpointState{}, ErrUnavailable
	}
	state := EndpointState{EndpointID: endpointID, Assignment: StoredAssignment{ID: uuid.UUID(row.HighestAssignmentID.Bytes).String(), Revision: uint64(row.HighestAssignmentRevision), Digest: row.HighestAssignmentDigest}}
	if row.EffectiveState.Valid {
		state.State = protocol.HomebrewMirrorEffectiveStateV1(row.EffectiveState.String)
	}
	return state, nil
}

func (tx *postgresTransaction) SaveEndpointState(ctx context.Context, state EndpointState) error {
	endpoint, endpointErr := canonicalid.Read(state.EndpointID)
	assignment, assignmentErr := canonicalid.Read(state.Assignment.ID)
	if endpointErr != nil || assignmentErr != nil || state.Assignment.Revision == 0 || state.Assignment.Revision > math.MaxInt64 {
		return ErrInvalidInput
	}
	var effective pgtype.Text
	if state.State != "" {
		effective = pgtype.Text{String: string(state.State), Valid: true}
	}
	if err := tx.queries.UpsertMirrorAssignmentEndpointState(ctx, mirrorassignmentdb.UpsertMirrorAssignmentEndpointStateParams{EndpointID: pgconv.UUID(endpoint), AssignmentID: pgconv.UUID(assignment), AssignmentRevision: int64(state.Assignment.Revision), AssignmentDigest: state.Assignment.Digest, EffectiveState: effective}); err != nil {
		return ErrUnavailable
	}
	return nil
}
