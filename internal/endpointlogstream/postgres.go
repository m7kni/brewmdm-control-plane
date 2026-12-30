package endpointlogstream

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"errors"
	"math/big"
	"strconv"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	contract "github.com/m7kni/brewmdm-protocol/go/endpointlogstream"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/deviceauthority"
	"github.com/m7kni/brewmdm-control-plane/internal/devicescope"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/endpointlogstreamdb"
)

// PostgresRepository owns the transaction which re-checks device-session
// custody immediately before persisting an accepted batch.
type PostgresRepository struct {
	pool   *pgxpool.Pool
	limits func(context.Context, pgx.Tx) (runtimesettings.EndpointLogLimits, error)
}

const endpointLogQueryMaximumRecords = 1000

func NewPostgresRepository(pool *pgxpool.Pool) *PostgresRepository {
	settings := runtimesettings.NewStore(pool, runtimesettings.Shipped)
	return &PostgresRepository{pool: pool, limits: settings.EndpointLogLimits}
}

func (p *PostgresRepository) Resolve(ctx context.Context, token []byte) (Custody, error) {
	if p == nil || p.pool == nil || len(token) != sha256.Size {
		return Custody{}, ErrUnavailable
	}
	var c Custody
	err := p.pool.QueryRow(ctx, `SELECT instance_record.instance_id::text, endpoint_record.id::text, key_record.public_key
FROM device_sessions session_record JOIN managed_endpoints endpoint_record ON endpoint_record.id=session_record.device_id
JOIN device_keys key_record ON key_record.id=session_record.key_id AND key_record.device_id=session_record.device_id
JOIN brewmdm_instance_identity instance_record ON instance_record.singleton
WHERE session_record.token_digest=$1 AND session_record.status='active' AND endpoint_record.status='active' AND key_record.status='active'
AND session_record.idle_expires_at>clock_timestamp() AND session_record.absolute_expires_at>clock_timestamp()`, token).Scan(&c.InstanceID, &c.DeviceID, &c.PublicKey)
	if errors.Is(err, pgx.ErrNoRows) {
		return Custody{}, ErrAuthority
	}
	if err != nil {
		return Custody{}, ErrUnavailable
	}
	c.SessionToken = append([]byte(nil), token...)
	return c, nil
}
func (p *PostgresRepository) Commit(ctx context.Context, supplied Custody, batch Batch, receipt Receipt) (Receipt, bool, error) {
	if p == nil || p.pool == nil || len(supplied.SessionToken) != sha256.Size {
		return Receipt{}, false, ErrUnavailable
	}
	var result Receipt
	var replayed bool
	err := store.WithTx(ctx, p.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		locked, err := deviceauthority.ResolveActiveSession(ctx, tx, endpoint.SessionTokenDigest(supplied.SessionToken))
		if errors.Is(err, deviceauthority.ErrUnauthorized) {
			return ErrAuthority
		}
		if err != nil {
			return ErrUnavailable
		}
		var instanceID string
		var key []byte
		err = tx.QueryRow(ctx, `SELECT instance_record.instance_id::text, key_record.public_key
			FROM device_keys AS key_record
			JOIN brewmdm_instance_identity AS instance_record ON instance_record.singleton
			WHERE key_record.id=$1::uuid AND key_record.device_id=$2::uuid`, locked.KeyID, locked.DeviceID).Scan(&instanceID, &key)
		if err != nil {
			return ErrUnavailable
		}
		deviceID := locked.DeviceID
		if instanceID != supplied.InstanceID || deviceID != supplied.DeviceID || !bytes.Equal(key, supplied.PublicKey) {
			return ErrAuthority
		}
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		var state, retention string
		var issued, expires time.Time
		err = tx.QueryRow(ctx, `SELECT state, retention_class, issued_at, expires_at FROM endpoint_log_stream_configurations WHERE device_id=$1 FOR UPDATE`, deviceID).Scan(&state, &retention, &issued, &expires)
		if errors.Is(err, pgx.ErrNoRows) || err == nil && (state != "enabled" || !expires.After(now)) {
			return ErrRefused
		}
		if err != nil {
			return ErrUnavailable
		}
		if retention != "diagnostic" && retention != "audit" || !expires.After(issued) {
			return ErrUnavailable
		}
		if retention != string(contract.RetentionClassV1Diagnostic) && batch.requiresDiagnosticRetention() {
			return ErrRefused
		}
		batchID, err := canonicalid.Read(batch.Envelope.BatchID)
		if err != nil {
			return ErrInvalid
		}
		instanceUUID, instanceErr := canonicalid.Read(instanceID)
		if instanceErr != nil {
			return ErrInvalid
		}
		var used, batchCount int64
		err = tx.QueryRow(ctx, `SELECT payload_bytes,batch_count FROM endpoint_log_stream_lock_usage($1)`, instanceUUID).Scan(&used, &batchCount)
		if err != nil {
			return ErrUnavailable
		}
		if used < 0 || batchCount < 0 {
			return ErrUnavailable
		}
		rawHash := sha256.Sum256(batch.Raw)
		var storedRaw []byte
		var existing Receipt
		err = tx.QueryRow(ctx, `SELECT payload, batch_id::text, first_sequence::text, last_sequence::text, receipt_id::text, received_at FROM endpoint_log_stream_batches WHERE instance_id=$1 AND device_id=$2 AND batch_id=$3`, instanceID, deviceID, batchID).Scan(&storedRaw, &existing.BatchID, &existing.FirstSequence, &existing.LastSequence, &existing.StreamReceiptID, &existing.ReceivedAt)
		if err == nil {
			if !bytes.Equal(storedRaw, batch.Raw) {
				return ErrRefused
			}
			existing.Disposition = "replayed"
			result, replayed = existing, true
			return nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return ErrUnavailable
		}
		var refusedHash []byte
		var refused Receipt
		err = tx.QueryRow(ctx, `SELECT batch_sha256,batch_id::text,first_sequence::text,last_sequence::text,receipt_id::text,received_at FROM endpoint_log_stream_refused_receipts WHERE instance_id=$1 AND device_id=$2 AND batch_id=$3`, instanceID, deviceID, batchID).Scan(&refusedHash, &refused.BatchID, &refused.FirstSequence, &refused.LastSequence, &refused.StreamReceiptID, &refused.ReceivedAt)
		if err == nil {
			if !bytes.Equal(refusedHash, rawHash[:]) {
				return ErrRefused
			}
			refused.Disposition = "refused"
			result = refused
			return nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return ErrUnavailable
		}
		batchBytes := int64(len(batch.Raw))
		limits, err := p.limits(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		// The locked instance total is also an upper bound on this device's usage.
		full := used > limits.InstanceBytes-batchBytes
		if !full && used > limits.DeviceBytes-batchBytes {
			var deviceBytes int64
			if err := tx.QueryRow(ctx, `SELECT COALESCE(sum(octet_length(payload)),0) FROM endpoint_log_stream_batches WHERE instance_id=$1 AND device_id=$2`, instanceID, deviceID).Scan(&deviceBytes); err != nil {
				return ErrUnavailable
			}
			full = deviceBytes > limits.DeviceBytes-batchBytes
		}
		if full {
			var total, deviceCount int64
			if err := tx.QueryRow(ctx, `SELECT count(*), count(*) FILTER (WHERE device_id=$2) FROM endpoint_log_stream_refused_receipts WHERE instance_id=$1`, instanceID, deviceID).Scan(&total, &deviceCount); err != nil || total >= limits.InstanceRefusals || deviceCount >= limits.DeviceRefusals {
				return ErrUnavailable
			}
			firstSequence, firstErr := strconv.ParseInt(batch.Envelope.FirstSequence, 10, 64)
			lastSequence, lastErr := strconv.ParseInt(batch.Envelope.LastSequence, 10, 64)
			if firstErr != nil || lastErr != nil {
				return ErrInvalid
			}
			receiptID := uuid.New()
			result = receipt
			result.StreamReceiptID, result.ReceivedAt, result.Disposition = receiptID.String(), now.UTC(), "refused"
			_, err = tx.Exec(ctx, `INSERT INTO endpoint_log_stream_refused_receipts(id,instance_id,device_id,batch_id,first_sequence,last_sequence,batch_sha256,retention_class,received_at,receipt_id) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`, uuid.New(), instanceID, deviceID, batchID, firstSequence, lastSequence, rawHash[:], retention, result.ReceivedAt, receiptID)
			if err != nil {
				return ErrUnavailable
			}
			return nil
		}
		receiptID, rowID := uuid.New(), uuid.New()
		result = receipt
		result.StreamReceiptID, result.ReceivedAt, result.Disposition = receiptID.String(), now.UTC(), "accepted"
		deviceUUID, deviceErr := canonicalid.Read(deviceID)
		firstSequence, firstErr := strconv.ParseInt(batch.Envelope.FirstSequence, 10, 64)
		lastSequence, lastErr := strconv.ParseInt(batch.Envelope.LastSequence, 10, 64)
		recordCount, countErr := strconv.ParseInt(batch.Envelope.RecordCount, 10, 64)
		if instanceErr != nil || deviceErr != nil || firstErr != nil || lastErr != nil || countErr != nil {
			return ErrInvalid
		}
		inserted, err := endpointlogstreamdb.New(tx).InsertEndpointLogBatch(ctx, endpointlogstreamdb.InsertEndpointLogBatchParams{
			ID: pgconv.UUID(rowID), InstanceID: pgconv.UUID(instanceUUID), DeviceID: pgconv.UUID(deviceUUID),
			BatchID: pgconv.UUID(batchID), FirstSequence: firstSequence, LastSequence: lastSequence,
			RecordCount: recordCount, Payload: batch.Raw, BatchSha256: rawHash[:],
			PayloadSha256: batch.PayloadDigest, LossLedgerSha256: batch.LossDigest,
			Signature: mustDecode(batch.Envelope.Signature.Value), RetentionClass: retention,
			ReceivedAt: pgtype.Timestamptz{Time: result.ReceivedAt, Valid: true}, ReceiptID: pgconv.UUID(receiptID),
		})
		if err != nil || !inserted.ReceiptID.Valid || inserted.ReceiptID.Bytes != receiptID ||
			!inserted.ReceivedAt.Valid || !inserted.ReceivedAt.Time.Equal(result.ReceivedAt) {
			return ErrUnavailable
		}
		records := flatten(batch.Envelope.ResourceLogs)
		if len(records) == 0 {
			return ErrInvalid
		}
		for _, record := range records {
			// Keep the owner-visible projection within its existing vocabulary.
			// The signed diagnostic payload above retains the exact cause.
			if resolveResponseCause(record.Cause) {
				record.Cause = "invalid-response"
			}
			if _, err = tx.Exec(ctx, `INSERT INTO endpoint_log_stream_records(batch_id,instance_id,device_id,occurred_at,component,event,stage,cause,disposition) VALUES($1,$2,$3,$4,$5,$6,NULLIF($7,''),NULLIF($8,''),NULLIF($9,''))`, rowID, instanceID, deviceID, record.OccurredAt, record.Component, record.Event, record.Stage, record.Cause, record.Disposition); err != nil {
				return ErrUnavailable
			}
		}
		if err := appendLocalCommandOutcomes(ctx, tx, deviceUUID, result.ReceivedAt, batch.Envelope.ResourceLogs); err != nil {
			return ErrUnavailable
		}
		for _, loss := range batch.Envelope.LossIntervals {
			if _, err = tx.Exec(ctx, `INSERT INTO endpoint_log_stream_loss_intervals(batch_id,first_sequence,last_sequence,severity,reason) VALUES($1,$2,$3,$4,$5)`, rowID, loss.FirstSequence, loss.LastSequence, loss.Severity, loss.Reason); err != nil {
				return ErrUnavailable
			}
		}
		_, err = tx.Exec(ctx, `INSERT INTO endpoint_log_stream_audit_events(id,instance_id,device_id,batch_id,event,occurred_at) VALUES($1,$2,$3,$4,'batch-accepted',$5)`, uuid.New(), instanceID, deviceID, rowID, result.ReceivedAt)
		if err != nil {
			return ErrUnavailable
		}
		return nil
	})
	if err != nil {
		return Receipt{}, false, err
	}
	return result, replayed, nil
}

// Only a newly accepted batch reaches this projection. Its audit events and
// their outbox entries roll back together with the batch and receipt.
func appendLocalCommandOutcomes(ctx context.Context, tx pgx.Tx, device uuid.UUID, receivedAt time.Time, resources []contract.ResourceLogsV1) error {
	appender := audit.NewPostgresAppender()
	for _, resource := range resources {
		for _, scope := range resource.ScopeLogs {
			for _, record := range scope.LogRecords {
				entry, err := audit.NewPackageLocalCommandReported(device, receivedAt, record)
				if err != nil {
					return err
				}
				if entry != nil {
					if err := appender.Append(ctx, tx, entry); err != nil {
						return err
					}
				}
			}
		}
	}
	return nil
}

func (p *PostgresRepository) Configuration(ctx context.Context, deviceID string) (Configuration, error) {
	if p == nil || p.pool == nil {
		return Configuration{}, ErrUnavailable
	}
	var c Configuration
	err := p.pool.QueryRow(ctx, `SELECT device_id::text,state,retention_class,issued_at,expires_at,revision FROM endpoint_log_stream_configurations WHERE device_id=$1`, deviceID).Scan(&c.DeviceID, &c.State, &c.RetentionClass, &c.IssuedAt, &c.ExpiresAt, &c.Revision)
	if errors.Is(err, pgx.ErrNoRows) {
		return Configuration{}, ErrInvalid
	}
	if err != nil {
		return Configuration{}, ErrUnavailable
	}
	return c, nil
}
func (p *PostgresRepository) OwnerConfiguration(ctx context.Context, session auth.Session, deviceID string) (Configuration, error) {
	if p == nil || p.pool == nil {
		return Configuration{}, ErrUnavailable
	}
	var result Configuration
	err := store.WithTx(ctx, p.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if _, err := freshOwner(ctx, tx, session, authz.DiagnosticsManage, deviceID); err != nil {
			return err
		}
		var activeDeviceID string
		if err := tx.QueryRow(ctx, `SELECT id::text FROM managed_endpoints WHERE id=$1 AND status='active' FOR UPDATE`, deviceID).Scan(&activeDeviceID); errors.Is(err, pgx.ErrNoRows) {
			return ErrRefused
		} else if err != nil {
			return ErrUnavailable
		}
		err := tx.QueryRow(ctx, `SELECT device_id::text,state,retention_class,issued_at,expires_at,revision FROM endpoint_log_stream_configurations WHERE device_id=$1`, deviceID).Scan(&result.DeviceID, &result.State, &result.RetentionClass, &result.IssuedAt, &result.ExpiresAt, &result.Revision)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrInvalid
		}
		if err != nil {
			return ErrUnavailable
		}
		return nil
	})
	if err != nil {
		return Configuration{}, err
	}
	return result, nil
}

func (p *PostgresRepository) SetConfiguration(ctx context.Context, session auth.Session, configuration Configuration, audit Audit) error {
	_, err := p.SetConfigurationResult(ctx, session, configuration, audit)
	return err
}

func (p *PostgresRepository) SetConfigurationResult(ctx context.Context, session auth.Session, configuration Configuration, _ Audit) (Configuration, error) {
	if p == nil || p.pool == nil {
		return Configuration{}, ErrUnavailable
	}
	var result Configuration
	err := store.WithTx(ctx, p.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		actor, err := freshOwner(ctx, tx, session, authz.DiagnosticsManage, configuration.DeviceID)
		if err != nil {
			return err
		}
		var activeDeviceID string
		err = tx.QueryRow(ctx, `SELECT id::text FROM managed_endpoints WHERE id=$1 AND status='active' FOR UPDATE`, configuration.DeviceID).Scan(&activeDeviceID)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrRefused
		}
		if err != nil {
			return ErrUnavailable
		}

		priorState := "absent"
		currentRevision := int64(0)
		var currentState, currentRetention string
		var currentIssued, currentExpires time.Time
		err = tx.QueryRow(ctx, `SELECT state, retention_class, issued_at, expires_at, revision FROM endpoint_log_stream_configurations WHERE device_id=$1 FOR UPDATE`, configuration.DeviceID).Scan(&currentState, &currentRetention, &currentIssued, &currentExpires, &currentRevision)
		if errors.Is(err, pgx.ErrNoRows) {
			// The missing row is the virtual disabled revision zero. The
			// endpoint lock above serializes this decision with every write.
			currentRevision = 0
		} else if err != nil {
			return ErrUnavailable
		} else {
			priorState = currentState
			if currentRevision <= 0 || (currentState != "disabled" && currentState != "enabled") || (currentRetention != "diagnostic" && currentRetention != "audit") || !currentExpires.After(currentIssued) {
				return ErrUnavailable
			}
		}
		if currentRevision != configuration.ExpectedRevision {
			return ErrConflict
		}
		if currentRevision == int64(^uint64(0)>>1) {
			return ErrUnavailable
		}

		// Do not read PostgreSQL time until the expected revision has
		// matched. This keeps a stale request entirely side-effect free,
		// including its relative expiry calculation.
		databaseNow, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		lifetime := configuration.ExpiresAt.Sub(configuration.IssuedAt)
		if configuration.ExpiresInSeconds != 0 {
			if configuration.ExpiresInSeconds > contract.EndpointLogStreamV1ConfigurationMaximumLifetimeSeconds {
				return ErrInvalid
			}
			lifetime = time.Duration(configuration.ExpiresInSeconds) * time.Second
		}
		if lifetime <= 0 || lifetime > time.Duration(contract.EndpointLogStreamV1ConfigurationMaximumLifetimeSeconds)*time.Second {
			return ErrInvalid
		}
		issuedAt := databaseNow
		expiresAt := databaseNow.Add(lifetime)
		var instanceID string
		err = tx.QueryRow(ctx, `SELECT instance_id::text FROM brewmdm_instance_identity WHERE singleton`).Scan(&instanceID)
		if err != nil {
			return ErrUnavailable
		}
		nextRevision := currentRevision + 1
		configuredAt := databaseNow
		command, err := tx.Exec(ctx, `INSERT INTO endpoint_log_stream_configurations(device_id,state,retention_class,issued_at,expires_at,revision,configured_by_user_id,configured_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8) ON CONFLICT(device_id) DO UPDATE SET state=excluded.state,retention_class=excluded.retention_class,issued_at=excluded.issued_at,expires_at=excluded.expires_at,revision=excluded.revision,configured_by_user_id=excluded.configured_by_user_id,configured_at=excluded.configured_at`, configuration.DeviceID, configuration.State, configuration.RetentionClass, issuedAt, expiresAt, nextRevision, actor, configuredAt)
		if err != nil {
			return ErrUnavailable
		}
		if command.RowsAffected() != 1 {
			return ErrRefused
		}
		_, err = tx.Exec(ctx, `INSERT INTO endpoint_log_stream_audit_events(id,instance_id,device_id,actor_user_id,event,prior_state,new_state,configuration_expires_at,occurred_at) VALUES($1,$2,$3,$4,'configuration-set',$5,$6,$7,$8)`, uuid.New(), instanceID, configuration.DeviceID, actor, priorState, configuration.State, expiresAt, configuredAt)
		if err != nil {
			return ErrUnavailable
		}
		if auth.RecordAgentResource(ctx, tx, configuration.DeviceID) != nil {
			return ErrUnavailable
		}
		result = Configuration{DeviceID: configuration.DeviceID, State: configuration.State, RetentionClass: configuration.RetentionClass, IssuedAt: issuedAt, ExpiresAt: expiresAt, Revision: nextRevision}
		return nil
	})
	if err != nil {
		return Configuration{}, err
	}
	return result, nil
}
func (p *PostgresRepository) Query(ctx context.Context, session auth.Session, query Query) (QueryResult, error) {
	if p == nil || p.pool == nil {
		return QueryResult{}, ErrUnavailable
	}
	var result QueryResult
	exact := resolveResponseCause(query.Cause)
	options := pgx.TxOptions{}
	if exact {
		options.IsoLevel = pgx.RepeatableRead
	}
	err := store.WithTx(ctx, p.pool, options, func(tx pgx.Tx) error {
		actor, err := freshOwner(ctx, tx, session, authz.DiagnosticsManage, query.DeviceID)
		if err != nil {
			return err
		}
		var instanceID string
		if err = tx.QueryRow(ctx, `SELECT instance_id::text FROM brewmdm_instance_identity WHERE singleton`).Scan(&instanceID); err != nil {
			return ErrUnavailable
		}
		if exact {
			result, err = queryExactResolve(ctx, tx, instanceID, query)
		} else {
			result, err = queryCoarse(ctx, tx, instanceID, query)
		}
		if err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, `INSERT INTO endpoint_log_stream_audit_events(id,instance_id,device_id,actor_user_id,event,occurred_at) VALUES($1,$2,$3,$4,'records-queried',clock_timestamp())`, uuid.New(), instanceID, query.DeviceID, actor); err != nil {
			return ErrUnavailable
		}
		if auth.RecordAgentResource(ctx, tx, query.DeviceID) != nil {
			return ErrUnavailable
		}
		return nil
	})
	if err != nil {
		return QueryResult{}, err
	}
	return result, nil
}

func queryCoarse(ctx context.Context, tx pgx.Tx, instanceID string, query Query) (QueryResult, error) {
	var result QueryResult
	rows, err := tx.Query(ctx, `SELECT occurred_at,component,event,COALESCE(stage,''),COALESCE(cause,''),COALESCE(disposition,'') FROM endpoint_log_stream_records WHERE instance_id=$1 AND device_id=$2 AND occurred_at >= $3 AND occurred_at < $4 AND ($5='' OR component=$5) AND ($6='' OR event=$6) AND ($7='' OR stage=$7) AND ($8='' OR cause=$8) AND ($9='' OR disposition=$9) ORDER BY occurred_at DESC LIMIT $10`, instanceID, query.DeviceID, query.From.UTC(), query.To.UTC(), query.Component, query.Event, query.Stage, query.Cause, query.Disposition, endpointLogQueryMaximumRecords+1)
	if err != nil {
		return QueryResult{}, ErrUnavailable
	}
	defer rows.Close()
	for rows.Next() {
		var r Record
		r.DeviceID = query.DeviceID
		if err := rows.Scan(&r.OccurredAt, &r.Component, &r.Event, &r.Stage, &r.Cause, &r.Disposition); err != nil {
			return QueryResult{}, ErrUnavailable
		}
		if len(result.Records) == endpointLogQueryMaximumRecords {
			result.Truncated = true
			continue
		}
		result.Records = append(result.Records, r)
	}
	if rows.Err() != nil {
		return QueryResult{}, ErrUnavailable
	}
	return result, nil
}

type P1363Verifier struct{}

func (P1363Verifier) Verify(_ context.Context, publicKey, signed, signature []byte) error {
	if len(publicKey) != 65 || publicKey[0] != 4 || len(signature) != 64 || len(signed) == 0 {
		return ErrRefused
	}
	key, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), publicKey)
	if err != nil {
		return ErrRefused
	}
	r, s := new(big.Int).SetBytes(signature[:32]), new(big.Int).SetBytes(signature[32:])
	n := elliptic.P256().Params().N
	if r.Sign() <= 0 || r.Cmp(n) >= 0 || s.Sign() <= 0 || s.Cmp(n) >= 0 || s.Cmp(new(big.Int).Rsh(new(big.Int).Set(n), 1)) > 0 {
		return ErrRefused
	}
	digest := sha256.Sum256(signed)
	if !ecdsa.Verify(key, digest[:], r, s) {
		return ErrRefused
	}
	return nil
}

// freshOwner resolves a browser session covering deviceID, or an admitted
// agent grant issued by an Owner, rechecked here with its token and issuer
// share-locked until commit. Every caller writes (configuration or audit) in
// this tx.
func freshOwner(ctx context.Context, tx pgx.Tx, session auth.Session, capability authz.Capability, deviceID string) (uuid.UUID, error) {
	if session.AgentGrant != nil {
		actor, err := canonicalid.Read(session.UserID)
		if err != nil || auth.RequireAgentGrant(ctx, tx, session, capability, true) != nil {
			return uuid.Nil, ErrRefused
		}
		return actor, nil
	}
	actor, err := canonicalid.Read(session.UserID)
	if err != nil || session.Scope != auth.GeneralSession {
		return uuid.Nil, ErrRefused
	}
	sid, err := canonicalid.Read(session.ID)
	if err != nil {
		return uuid.Nil, ErrRefused
	}
	deviceUUID, err := canonicalid.Read(deviceID)
	if err != nil {
		return uuid.Nil, ErrRefused
	}
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil || auth.RequireTargetedSessionCapability(ctx, tx, actor, sid, now, capability, false, devicescope.Target{Kind: devicescope.TargetEndpoint, ID: deviceUUID}) != nil {
		return uuid.Nil, ErrRefused
	}
	return actor, nil
}
func flatten(resources []contract.ResourceLogsV1) []Record {
	var records []Record
	for _, resource := range resources {
		for _, scope := range resource.ScopeLogs {
			for _, log := range scope.LogRecords {
				nanoseconds, err := strconv.ParseUint(log.TimeUnixNano, 10, 64)
				if err != nil || nanoseconds > uint64(^uint64(0)>>1) {
					return nil
				}
				record := Record{OccurredAt: time.Unix(0, int64(nanoseconds)).UTC()}
				for _, attribute := range log.Attributes {
					switch attribute.Key {
					case "brewmdm.component":
						record.Component = attribute.Value.StringValue
					case "brewmdm.event":
						record.Event = attribute.Value.StringValue
					case "brewmdm.stage":
						record.Stage = attribute.Value.StringValue
					case "brewmdm.cause":
						record.Cause = attribute.Value.StringValue
					case "brewmdm.disposition":
						record.Disposition = attribute.Value.StringValue
					}
				}
				records = append(records, record)
			}
		}
	}
	return records
}
