package endpointsecret

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/secrettarget"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/targetplatform"
	protocolsecret "github.com/m7kni/brewmdm-protocol/go/endpointsecret"
)

type Cipher interface {
	Seal(context.Context, string, []byte) (SealedValue, error)
	Open(context.Context, string, SealedValue) ([]byte, error)
}

type SessionAuthorizer interface {
	AuthorizeEndpointSecrets(context.Context, pgx.Tx, auth.Session) error
}

// FreshSessionAuthorizer keeps mutation freshness separate from metadata reads.
// A write fails closed if the configured authorizer does not support freshness.
type FreshSessionAuthorizer interface {
	AuthorizeFreshEndpointSecrets(context.Context, pgx.Tx, auth.Session) error
}

type PostgresSessionAuthorizer struct{}

func (PostgresSessionAuthorizer) AuthorizeFreshEndpointSecrets(ctx context.Context, tx pgx.Tx, session auth.Session) error {
	if session.AgentGrant != nil {
		return requireAgentSecrets(ctx, tx, session)
	}
	userID, userErr := canonicalID(session.UserID)
	sessionID, sessionErr := canonicalID(session.ID)
	if userErr != nil || sessionErr != nil || session.Scope != auth.GeneralSession {
		return ErrForbidden
	}
	now, err := storepkg.DatabaseNow(ctx, tx)
	if err != nil {
		return ErrUnavailable
	}
	if err := auth.RequireFreshSessionCapability(ctx, tx, userID, sessionID, now, authz.EndpointSecretsManage); err != nil {
		if errors.Is(err, auth.ErrSessionUnavailable) {
			return ErrForbidden
		}
		return ErrUnavailable
	}
	return nil
}

func (PostgresSessionAuthorizer) AuthorizeEndpointSecrets(ctx context.Context, tx pgx.Tx, session auth.Session) error {
	if session.AgentGrant != nil {
		return requireAgentSecrets(ctx, tx, session)
	}
	userID, userErr := canonicalID(session.UserID)
	sessionID, sessionErr := canonicalID(session.ID)
	if userErr != nil || sessionErr != nil || session.Scope != auth.GeneralSession {
		return ErrForbidden
	}
	now, err := storepkg.DatabaseNow(ctx, tx)
	if err != nil {
		return ErrUnavailable
	}
	if err := auth.RequireSessionCapability(ctx, tx, userID, sessionID, now, authz.EndpointSecretsManage); err != nil {
		if errors.Is(err, auth.ErrSessionUnavailable) {
			return ErrForbidden
		}
		return ErrUnavailable
	}
	return nil
}

func requireAgentSecrets(ctx context.Context, tx pgx.Tx, session auth.Session) error {
	err := auth.RequireAgentDeviceSecrets(ctx, tx, session, authz.EndpointSecretsManage, true)
	if errors.Is(err, auth.ErrSessionUnavailable) {
		return ErrForbidden
	}
	return err
}

type Service struct {
	pool       *pgxpool.Pool
	cipher     Cipher
	authorizer SessionAuthorizer
	audit      audit.Appender
}

func NewService(pool *pgxpool.Pool, cipher Cipher, authorizer SessionAuthorizer) (*Service, error) {
	if pool == nil || cipher == nil || authorizer == nil {
		return nil, errors.New("endpoint secret service dependencies are required")
	}
	return &Service{pool: pool, cipher: cipher, authorizer: authorizer, audit: audit.NewPostgresAppender()}, nil
}

func (service *Service) Set(ctx context.Context, session auth.Session, input SetInput) (View, error) {
	endpoints, groups, ok := validSetInput(input)
	if !ok {
		return View{}, ErrInvalid
	}
	secretID, revisionID := uuid.New(), uuid.New()
	sealed, err := service.cipher.Seal(ctx, revisionID.String(), []byte(input.Value))
	if err != nil {
		return View{}, ErrUnavailable
	}
	defer clearSealed(&sealed)

	var view View
	err = service.withWriteTx(ctx, session, len(groups) != 0, func(tx pgx.Tx) error {
		var now pgtype.Timestamptz
		if err := tx.QueryRow(ctx, "SELECT clock_timestamp()").Scan(&now); err != nil {
			return err
		}
		actor, err := canonicalID(session.UserID)
		if err != nil {
			return ErrForbidden
		}
		if _, err := tx.Exec(ctx, `INSERT INTO endpoint_secrets (id, display_name, environment_variable_name, created_by_user_id, created_at) VALUES ($1,$2,$3,$4,$5)`, secretID, input.DisplayName, input.EnvironmentVariableName, actor, now); err != nil {
			return classifyWrite(err)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO endpoint_secret_revisions (id,secret_id,dek_generation,aad_version,nonce,ciphertext,tag,created_by_user_id,created_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`, revisionID, secretID, sealed.DEKGeneration, sealed.AADVersion, sealed.Nonce, sealed.Ciphertext, sealed.Tag, actor, now); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE endpoint_secrets SET current_revision_id=$2 WHERE id=$1`, secretID, revisionID); err != nil {
			return err
		}
		if err := replaceTargets(ctx, tx, secretID, endpoints, groups); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO endpoint_secret_audit_events (action,secret_id,revision_id,actor_user_id,occurred_at) VALUES ('set',$1,$2,$3,$4)`, secretID, revisionID, actor, now); err != nil {
			return err
		}
		if err := auth.RecordAgentResource(ctx, tx, secretID.String()); err != nil {
			return err
		}
		skipped, err := skippedMembers(ctx, tx, secretID)
		if err != nil {
			return err
		}
		timestamp := now.Time.UTC()
		revision := revisionID.String()
		view = View{ID: secretID.String(), RevisionID: &revision, DisplayName: input.DisplayName, EnvironmentVariableName: input.EnvironmentVariableName, Targets: Target{EndpointIDs: endpoints, GroupIDs: groups}, CreatedAt: timestamp, SkippedTargets: skipped}
		return nil
	})
	if err != nil {
		return View{}, err
	}
	return view, nil
}

func (service *Service) Rotate(ctx context.Context, session auth.Session, secret string, value string) (View, error) {
	secretID, err := canonicalID(secret)
	if err != nil || !validValue(value) {
		return View{}, ErrInvalid
	}
	revisionID := uuid.New()
	sealed, err := service.cipher.Seal(ctx, revisionID.String(), []byte(value))
	if err != nil {
		return View{}, ErrUnavailable
	}
	defer clearSealed(&sealed)
	var view View
	err = service.withWriteTx(ctx, session, false, func(tx pgx.Tx) error {
		var deleted pgtype.Timestamptz
		if err := tx.QueryRow(ctx, `SELECT deleted_at FROM endpoint_secrets WHERE id=$1 FOR UPDATE`, secretID).Scan(&deleted); errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		} else if err != nil {
			return err
		} else if deleted.Valid {
			return ErrConflict
		}
		var now pgtype.Timestamptz
		if err := tx.QueryRow(ctx, "SELECT clock_timestamp()").Scan(&now); err != nil {
			return err
		}
		actor, err := canonicalID(session.UserID)
		if err != nil {
			return ErrForbidden
		}
		if _, err := tx.Exec(ctx, `INSERT INTO endpoint_secret_revisions (id,secret_id,dek_generation,aad_version,nonce,ciphertext,tag,created_by_user_id,created_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`, revisionID, secretID, sealed.DEKGeneration, sealed.AADVersion, sealed.Nonce, sealed.Ciphertext, sealed.Tag, actor, now); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE endpoint_secrets SET current_revision_id=$2,rotated_at=$3 WHERE id=$1`, secretID, revisionID, now); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO endpoint_secret_audit_events (action,secret_id,revision_id,actor_user_id,occurred_at) VALUES ('rotate',$1,$2,$3,$4)`, secretID, revisionID, actor, now); err != nil {
			return err
		}
		if err := auth.RecordAgentResource(ctx, tx, secretID.String()); err != nil {
			return err
		}
		loaded, err := readView(ctx, tx, secretID)
		if err != nil {
			return err
		}
		view = loaded
		return nil
	})
	if err != nil {
		return View{}, err
	}
	return view, nil
}

func (service *Service) Delete(ctx context.Context, session auth.Session, secret string) error {
	secretID, err := canonicalID(secret)
	if err != nil {
		return ErrInvalid
	}
	return service.withWriteTx(ctx, session, false, func(tx pgx.Tx) error {
		var now pgtype.Timestamptz
		if err := tx.QueryRow(ctx, "SELECT clock_timestamp()").Scan(&now); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `UPDATE endpoint_secrets SET current_revision_id=NULL,deleted_at=$2 WHERE id=$1 AND deleted_at IS NULL`, secretID, now)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		actor, err := canonicalID(session.UserID)
		if err != nil {
			return ErrForbidden
		}
		if _, err = tx.Exec(ctx, `INSERT INTO endpoint_secret_audit_events (action,secret_id,actor_user_id,occurred_at) VALUES ('delete',$1,$2,$3)`, secretID, actor, now); err != nil {
			return err
		}
		return auth.RecordAgentResource(ctx, tx, secretID.String())
	})
}

func (service *Service) List(ctx context.Context, session auth.Session) ([]View, error) {
	var result []View
	err := service.withTx(ctx, session, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT id FROM endpoint_secrets ORDER BY created_at,id`)
		if err != nil {
			return err
		}
		defer rows.Close()
		var ids []uuid.UUID
		for rows.Next() {
			var id uuid.UUID
			if err := rows.Scan(&id); err != nil {
				return err
			}
			ids = append(ids, id)
		}
		if err := rows.Err(); err != nil {
			return err
		}
		for _, id := range ids {
			view, err := readView(ctx, tx, id)
			if err != nil {
				return err
			}
			result = append(result, view)
		}
		entry, err := audit.NewEndpointSecretMetadataList(session.UserID, len(result))
		if err != nil {
			return err
		}
		return service.audit.Append(ctx, tx, entry)
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

// Detail reads metadata and appends its access fact in the same transaction.
// Internal readView calls used to assemble mutation responses do not emit reads.
func (service *Service) Detail(ctx context.Context, session auth.Session, secret string) (View, error) {
	id, err := canonicalID(secret)
	if err != nil {
		return View{}, ErrInvalid
	}
	var result View
	err = service.withTx(ctx, session, func(tx pgx.Tx) error {
		var err error
		result, err = readView(ctx, tx, id)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		entry, err := audit.NewEndpointSecretMetadataDetail(session.UserID, id.String())
		if err != nil {
			return err
		}
		return service.audit.Append(ctx, tx, entry)
	})
	if err != nil {
		return View{}, err
	}
	return result, nil
}

func (service *Service) Deliver(ctx context.Context, endpointID string, correlation DeliveryCorrelation) (*protocolsecret.DeliveryV1, error) {
	endpoint, err := canonicalID(endpointID)
	if err != nil {
		return nil, ErrInvalid
	}
	operation, err1 := canonicalID(correlation.OperationID)
	attempt, err2 := canonicalID(correlation.DeliveryAttemptID)
	digest, err3 := base64.RawURLEncoding.DecodeString(correlation.OfferDigest)
	if err1 != nil || err2 != nil || err3 != nil || len(digest) != 32 || base64.RawURLEncoding.EncodeToString(digest) != correlation.OfferDigest {
		return nil, ErrInvalid
	}
	var delivery *protocolsecret.DeliveryV1
	err = service.withBareTx(ctx, func(tx pgx.Tx) error {
		if err := secrettarget.LockGroupDelivery(ctx, tx); err != nil {
			return err
		}
		var state string
		if err := tx.QueryRow(ctx, `SELECT state FROM operation_delivery_attempts WHERE id=$1 AND operation_id=$2 AND endpoint_id=$3 AND offer_digest=$4 FOR UPDATE`, attempt, operation, endpoint, digest).Scan(&state); errors.Is(err, pgx.ErrNoRows) {
			return ErrConflict
		} else if err != nil {
			return err
		} else if state != "offered" && state != "acknowledged" && state != "running" {
			return ErrConflict
		}
		deliveryID, bindings, err := service.deliveryBindings(ctx, tx, operation, attempt, endpoint, digest)
		if err != nil {
			return err
		}
		if len(bindings) == 0 {
			return nil
		}
		if len(bindings) > int(protocolsecret.EndpointSecretV1DeliverySecretsMaximum) {
			return ErrConflict
		}
		value := protocolsecret.DeliveryV1{SchemaID: protocolsecret.DeliverySchemaIDV1, ProtocolVersion: 1, OperationID: operation.String(), DeliveryAttemptID: attempt.String(), OfferDigest: correlation.OfferDigest, DeliveryID: deliveryID.String()}
		for _, binding := range bindings {
			plaintext, err := service.cipher.Open(ctx, binding.revisionID.String(), binding.sealed)
			if err != nil || !validValue(string(plaintext)) {
				clear(plaintext)
				return ErrUnavailable
			}
			value.Bindings = append(value.Bindings, protocolsecret.EnvironmentBindingV1{SecretID: binding.secretID.String(), RevisionID: binding.revisionID.String(), EnvironmentVariableName: binding.environment, WrappedValue: string(plaintext)})
			clear(plaintext)
		}
		raw, err := json.Marshal(value)
		if err != nil {
			return ErrUnavailable
		}
		decoded, err := protocolsecret.DecodeDeliveryV1(raw)
		if err != nil {
			return ErrUnavailable
		}
		delivery = &decoded
		return nil
	})
	return delivery, err
}

func (service *Service) AcceptReceipt(ctx context.Context, endpointID string, receipt protocolsecret.ReceiptV1) (protocolsecret.ReceiptV1, error) {
	endpoint, err := canonicalID(endpointID)
	raw, marshalErr := json.Marshal(receipt)
	validated, decodeErr := protocolsecret.DecodeReceiptV1(raw)
	if err != nil || marshalErr != nil || decodeErr != nil {
		return protocolsecret.ReceiptV1{}, ErrInvalid
	}
	deliveryID, _ := canonicalID(validated.DeliveryID)
	var result protocolsecret.ReceiptV1
	err = service.withBareTx(ctx, func(tx pgx.Tx) error {
		var existing string
		var state string
		var operationID, attemptID uuid.UUID
		var offerDigest []byte
		err := tx.QueryRow(ctx, `SELECT COALESCE(d.receipt::text,''),a.state,d.operation_id,d.delivery_attempt_id,d.offer_digest FROM endpoint_secret_deliveries d JOIN operation_delivery_attempts a ON a.id=d.delivery_attempt_id AND a.operation_id=d.operation_id AND a.endpoint_id=d.endpoint_id AND a.offer_digest=d.offer_digest WHERE d.id=$1 AND d.endpoint_id=$2 FOR UPDATE`, deliveryID, endpoint).Scan(&existing, &state, &operationID, &attemptID, &offerDigest)
		if errors.Is(err, pgx.ErrNoRows) ||
			state != "offered" && state != "acknowledged" && state != "running" {
			return ErrConflict
		}
		if err != nil {
			return err
		}
		if validated.OperationID != operationID.String() || validated.DeliveryAttemptID != attemptID.String() || validated.OfferDigest != base64.RawURLEncoding.EncodeToString(offerDigest) {
			return ErrConflict
		}
		if existing != "" {
			stored, err := protocolsecret.DecodeReceiptV1([]byte(existing))
			if err != nil || !sameReceipt(stored, validated) {
				return ErrConflict
			}
			result = stored
			return nil
		}
		rows, err := tx.Query(ctx, `SELECT secret_id,revision_id,environment_variable_name FROM endpoint_secret_delivery_bindings WHERE delivery_id=$1 ORDER BY environment_variable_name`, deliveryID)
		if err != nil {
			return err
		}
		defer rows.Close()
		var expected []protocolsecret.ReceiptBindingV1
		for rows.Next() {
			var secretID, revisionID uuid.UUID
			var environment string
			if err := rows.Scan(&secretID, &revisionID, &environment); err != nil {
				return err
			}
			expected = append(expected, protocolsecret.ReceiptBindingV1{SecretID: secretID.String(), RevisionID: revisionID.String(), EnvironmentVariableName: environment})
		}
		rows.Close()
		if validated.OperationID == "" || validated.Bindings == nil || !sameBindings(expected, validated.Bindings) {
			return ErrConflict
		}
		if validated.AcceptedAt > math.MaxInt64 {
			return ErrInvalid
		}
		acceptedAt := pgtype.Timestamptz{Time: time.Unix(int64(validated.AcceptedAt), 0).UTC(), Valid: true} // #nosec G115 -- bounded immediately above.
		tag, err := tx.Exec(ctx, `UPDATE endpoint_secret_deliveries SET receipt=$2::jsonb,accepted_at=$3 WHERE id=$1 AND receipt IS NULL`, deliveryID, raw, acceptedAt)
		if err != nil || tag.RowsAffected() != 1 {
			return ErrConflict
		}
		result = validated
		return nil
	})
	return result, err
}

type storedBinding struct {
	secretID, revisionID uuid.UUID
	environment          string
	sealed               SealedValue
}

func (service *Service) deliveryBindings(ctx context.Context, tx pgx.Tx, operation, attempt, endpoint uuid.UUID, digest []byte) (uuid.UUID, []storedBinding, error) {
	var deliveryID uuid.UUID
	err := tx.QueryRow(ctx, `SELECT id FROM endpoint_secret_deliveries WHERE operation_id=$1 AND delivery_attempt_id=$2 AND endpoint_id=$3 AND offer_digest=$4`, operation, attempt, endpoint, digest).Scan(&deliveryID)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return uuid.Nil, nil, err
	}
	existing := err == nil
	query := `SELECT r.secret_id,r.id,b.environment_variable_name,r.dek_generation,r.aad_version,r.nonce,r.ciphertext,r.tag FROM endpoint_secret_delivery_bindings b JOIN endpoint_secret_revisions r ON r.secret_id=b.secret_id AND r.id=b.revision_id WHERE b.delivery_id=$1 ORDER BY b.environment_variable_name`
	argument := any(deliveryID)
	if !existing {
		deliveryID = uuid.New()
		query = `SELECT DISTINCT s.id,r.id,s.environment_variable_name,r.dek_generation,r.aad_version,r.nonce,r.ciphertext,r.tag
			FROM endpoint_secrets s JOIN endpoint_secret_revisions r ON r.secret_id=s.id AND r.id=s.current_revision_id
			WHERE s.deleted_at IS NULL AND (
				EXISTS (SELECT 1 FROM endpoint_secret_device_targets t WHERE t.secret_id=s.id AND t.endpoint_id=$1)
				OR EXISTS (SELECT 1 FROM endpoint_secret_group_targets t
					JOIN device_groups g ON g.id=t.group_id
					JOIN device_group_revisions roster ON roster.group_id=g.id AND roster.revision=g.current_revision
					JOIN device_group_memberships m ON m.group_id=roster.group_id AND m.revision=roster.revision
					WHERE t.secret_id=s.id AND m.endpoint_id=$1 AND roster.protected_target_eligible))
			ORDER BY s.environment_variable_name`
		argument = endpoint
	}
	rows, err := tx.Query(ctx, query, argument)
	if err != nil {
		return uuid.Nil, nil, err
	}
	defer rows.Close()
	var bindings []storedBinding
	for rows.Next() {
		var binding storedBinding
		if err := rows.Scan(&binding.secretID, &binding.revisionID, &binding.environment, &binding.sealed.DEKGeneration, &binding.sealed.AADVersion, &binding.sealed.Nonce, &binding.sealed.Ciphertext, &binding.sealed.Tag); err != nil {
			return uuid.Nil, nil, err
		}
		bindings = append(bindings, binding)
	}
	if err := rows.Err(); err != nil {
		return uuid.Nil, nil, err
	}
	rows.Close()
	if existing || len(bindings) == 0 {
		return deliveryID, bindings, nil
	}
	var now pgtype.Timestamptz
	if err := tx.QueryRow(ctx, "SELECT clock_timestamp()").Scan(&now); err != nil {
		return uuid.Nil, nil, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO endpoint_secret_deliveries (id,operation_id,delivery_attempt_id,endpoint_id,offer_digest,delivered_at) VALUES ($1,$2,$3,$4,$5,$6)`, deliveryID, operation, attempt, endpoint, digest, now); err != nil {
		return uuid.Nil, nil, err
	}
	for _, binding := range bindings {
		if _, err := tx.Exec(ctx, `INSERT INTO endpoint_secret_delivery_bindings (delivery_id,secret_id,revision_id,environment_variable_name) VALUES ($1,$2,$3,$4)`, deliveryID, binding.secretID, binding.revisionID, binding.environment); err != nil {
			return uuid.Nil, nil, err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO endpoint_secret_audit_events (action,secret_id,revision_id,delivery_id,actor_endpoint_id,occurred_at) VALUES ('delivery',$1,$2,$3,$4,$5)`, binding.secretID, binding.revisionID, deliveryID, endpoint, now); err != nil {
			return uuid.Nil, nil, err
		}
	}
	return deliveryID, bindings, nil
}

func (service *Service) withTx(ctx context.Context, session auth.Session, fn func(pgx.Tx) error) error {
	return service.withBareTx(ctx, func(tx pgx.Tx) error {
		if service.audit == nil {
			return ErrUnavailable
		}
		if err := service.authorizer.AuthorizeEndpointSecrets(ctx, tx, session); err != nil {
			return err
		}
		if err := fn(tx); err != nil {
			return err
		}
		if session.AgentGrant != nil {
			return service.authorizer.AuthorizeEndpointSecrets(ctx, tx, session)
		}
		return nil
	})
}

func (service *Service) withWriteTx(ctx context.Context, session auth.Session, groupAdmission bool, fn func(pgx.Tx) error) error {
	return service.withBareTx(ctx, func(tx pgx.Tx) error {
		// Group writers can need the same user row when publishing a roster.
		// Take the lease before the authorizer locks the session and user.
		if groupAdmission {
			if err := secrettarget.LockGroupWriter(ctx, tx); err != nil {
				return err
			}
		}
		authorizer, ok := service.authorizer.(FreshSessionAuthorizer)
		if !ok {
			return ErrForbidden
		}
		if err := authorizer.AuthorizeFreshEndpointSecrets(ctx, tx, session); err != nil {
			return err
		}
		if err := fn(tx); err != nil {
			return err
		}
		// Re-observe freshness after business-row or target-lock waits. Authority
		// locks stay held; expiry during those waits must roll the write back.
		return authorizer.AuthorizeFreshEndpointSecrets(ctx, tx, session)
	})
}

func (service *Service) withBareTx(ctx context.Context, fn func(pgx.Tx) error) error {
	if service == nil || service.pool == nil {
		return ErrUnavailable
	}
	tx, err := service.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return ErrUnavailable
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := fn(tx); err != nil {
		if errors.Is(err, ErrInvalid) || errors.Is(err, ErrForbidden) || errors.Is(err, ErrNotFound) || errors.Is(err, ErrConflict) || errors.Is(err, ErrUnavailable) {
			return err
		}
		return ErrUnavailable
	}
	if err := tx.Commit(ctx); err != nil {
		return ErrUnavailable
	}
	return nil
}

func replaceTargets(ctx context.Context, tx pgx.Tx, secretID uuid.UUID, endpoints, groups []string) error {
	devices := make([]uuid.UUID, 0, len(endpoints))
	for _, raw := range endpoints {
		id, _ := canonicalID(raw)
		devices = append(devices, id)
	}
	// Secrets reach a device with an operation, which a Linux device takes none of.
	if err := targetplatform.RequireNoLinux(ctx, tx, devices); errors.Is(err, targetplatform.ErrLinux) {
		return fmt.Errorf("%w: %w", ErrConflict, err)
	} else if err != nil {
		return err
	}
	for _, id := range devices {
		if _, err := tx.Exec(ctx, `INSERT INTO endpoint_secret_device_targets (secret_id,endpoint_id) VALUES ($1,$2)`, secretID, id); err != nil {
			return classifyWrite(err)
		}
	}
	for _, raw := range groups {
		id, _ := canonicalID(raw)
		eligible, err := secrettarget.GroupEligible(ctx, tx, id)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrConflict
		}
		if err != nil {
			return err
		}
		if !eligible {
			return ErrForbidden
		}
		rollout, err := secrettarget.AgentRolloutInto(ctx, tx, id)
		if err != nil {
			return err
		}
		if rollout != "" {
			return AgentRolloutTargetError{Rollout: rollout}
		}
		if _, err := tx.Exec(ctx, `INSERT INTO endpoint_secret_group_targets (secret_id,group_id) VALUES ($1,$2)`, secretID, id); err != nil {
			return classifyWrite(err)
		}
	}
	return nil
}

func readView(ctx context.Context, tx pgx.Tx, id uuid.UUID) (View, error) {
	var view View
	var revision pgtype.UUID
	var created, rotated, deleted pgtype.Timestamptz
	if err := tx.QueryRow(ctx, `SELECT current_revision_id,display_name,environment_variable_name,created_at,rotated_at,deleted_at FROM endpoint_secrets WHERE id=$1`, id).Scan(&revision, &view.DisplayName, &view.EnvironmentVariableName, &created, &rotated, &deleted); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return View{}, ErrNotFound
		}
		return View{}, err
	}
	view.ID = id.String()
	view.CreatedAt = created.Time.UTC()
	if revision.Valid {
		value := uuid.UUID(revision.Bytes).String()
		view.RevisionID = &value
	}
	if rotated.Valid {
		value := rotated.Time.UTC()
		view.RotatedAt = &value
	}
	if deleted.Valid {
		value := deleted.Time.UTC()
		view.DeletedAt = &value
	}
	for _, target := range []struct {
		query string
		into  *[]string
	}{{`SELECT endpoint_id::text FROM endpoint_secret_device_targets WHERE secret_id=$1 ORDER BY endpoint_id`, &view.Targets.EndpointIDs}, {`SELECT group_id::text FROM endpoint_secret_group_targets WHERE secret_id=$1 ORDER BY group_id`, &view.Targets.GroupIDs}} {
		rows, err := tx.Query(ctx, target.query, id)
		if err != nil {
			return View{}, err
		}
		for rows.Next() {
			var value string
			if err := rows.Scan(&value); err != nil {
				rows.Close()
				return View{}, err
			}
			*target.into = append(*target.into, value)
		}
		rows.Close()
	}
	skipped, err := skippedMembers(ctx, tx, id)
	if err != nil {
		return View{}, err
	}
	view.SkippedTargets = skipped
	return view, nil
}

// skippedMembers names the members of the secret's target groups whose platform takes no secret.
func skippedMembers(ctx context.Context, tx pgx.Tx, id uuid.UUID) ([]targetplatform.Skipped, error) {
	var members []string
	if err := tx.QueryRow(ctx, `SELECT COALESCE(array_agg(DISTINCT member.endpoint_id::text), '{}') FROM endpoint_secret_group_targets AS target
		JOIN device_groups AS device_group ON device_group.id=target.group_id
		JOIN device_group_memberships AS member ON member.group_id=device_group.id AND member.revision=device_group.current_revision
		WHERE target.secret_id=$1`, id).Scan(&members); err != nil {
		return nil, err
	}
	return targetplatform.SkippedAmong(ctx, tx, members)
}

func validSetInput(input SetInput) ([]string, []string, bool) {
	if strings.TrimSpace(input.DisplayName) == "" || input.DisplayName != strings.TrimSpace(input.DisplayName) || !validEnvironment(input.EnvironmentVariableName) || !validValue(input.Value) {
		return nil, nil, false
	}
	endpoints, endpointOK := canonicalIDs(input.Targets.EndpointIDs)
	groups, groupOK := canonicalIDs(input.Targets.GroupIDs)
	return endpoints, groups, endpointOK && groupOK && len(endpoints)+len(groups) > 0
}

func validEnvironment(value string) bool {
	if value == "" || uint64(len(value)) > protocolsecret.EndpointSecretV1EnvironmentVariableNameAsciiBytesMaximum {
		return false
	}
	for index, character := range []byte(value) {
		letter := character >= 'A' && character <= 'Z' || character >= 'a' && character <= 'z'
		digit := character >= '0' && character <= '9'
		if index == 0 && !letter && character != '_' {
			return false
		}
		if index > 0 && !letter && !digit && character != '_' {
			return false
		}
	}
	return true
}

func validValue(value string) bool {
	return value != "" && utf8.ValidString(value) && !strings.ContainsRune(value, 0) && uint64(len(value)) <= protocolsecret.EndpointSecretV1WrappedValueUtf8BytesMaximum
}

func canonicalIDs(values []string) ([]string, bool) {
	result := append([]string(nil), values...)
	sort.Strings(result)
	for index, value := range result {
		id, err := canonicalID(value)
		if err != nil || index > 0 && result[index-1] == value {
			return nil, false
		}
		result[index] = id.String()
	}
	return result, true
}

func canonicalID(value string) (uuid.UUID, error) { return canonicalid.ParseOr(value, ErrInvalid) }

func clearSealed(value *SealedValue) {
	clear(value.Nonce)
	clear(value.Ciphertext)
	clear(value.Tag)
}

func classifyWrite(err error) error {
	var postgres *pgconn.PgError
	if errors.As(err, &postgres) && (postgres.Code == "23503" || postgres.Code == "23505" || postgres.Code == "23514") {
		return ErrConflict
	}
	return err
}

func sameBindings(left, right []protocolsecret.ReceiptBindingV1) bool {
	leftJSON, _ := json.Marshal(left)
	rightJSON, _ := json.Marshal(right)
	return string(leftJSON) == string(rightJSON)
}

func sameReceipt(left, right protocolsecret.ReceiptV1) bool {
	leftJSON, _ := json.Marshal(left)
	rightJSON, _ := json.Marshal(right)
	return string(leftJSON) == string(rightJSON)
}
